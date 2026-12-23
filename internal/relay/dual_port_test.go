package relay_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"media-relay-go/internal/device"
	"media-relay-go/internal/relay"
	"media-relay-go/internal/store"
)

func TestDualPortIsolationAndUnifiedRouting(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	const apiKey = "rk_dual_port_test_key"
	st.Write(func(db *store.DB) {
		db.RequireAPIKey = true
		db.RelayAPIKey = apiKey
		db.AutoApprove = true
	})

	eng.AdminH = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("admin-ok:" + r.URL.Path))
	})
	eng.AdminPort = 8600
	eng.RelayPort = 8601

	// 1. :8600 管理端口放行 /panel 与 /relay-api/state
	for _, p := range []string{"/", "/panel", "/relay-api/state"} {
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, p, nil), 8600)
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin port %s want 200, got %d (%s)", p, rec.Code, rec.Body.String())
		}
	}

	// 2. :8600 管理端口禁止任何业务代理请求
	{
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/_p/txsp/app/vv/getvinfo", nil), 8600)
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("admin port relay path want 403, got %d", rec.Code)
		}
	}

	// 3. :8601 业务端口禁止直接或绕过前缀访问管理路由
	for _, p := range []string{
		"/panel",
		"/relay-api/state",
		"/_rk/" + apiKey + "/panel",
		"/_p/txsp/app/vv/panel",
		"/_rk/" + apiKey + "/_p/txsp/app/vv/relay-api/state",
	} {
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, p, nil), 8601)
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("relay port admin path %s want 403, got %d", p, rec.Code)
		}
	}

	// 4. :8601 缺少 /_p/ 统一路由前缀时拒绝并返回 400
	{
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/getvinfo", nil), 8601)
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("relay port missing /_p/ want 400, got %d", rec.Code)
		}
	}

	// 5. :8601 指定未知平台返回 404
	{
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/_p/nonexistent/app/api/ping", nil), 8601)
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown platform want 404, got %d", rec.Code)
		}
	}

	// 6. 验证 txsp App/TV 在统一 :8601 路由下的防升级拦截与精确路由识别
	allPlatforms := []struct {
		plat   string
		ct     string
		sub    string
		updUrl string
	}{
		{"txsp", "app", "access", "/__upd/version.tgpa.qq.com/check"},
		{"txsp", "tv", "vv", "/__upd/tv.tgp.qq.com/check"},
	}
	for _, tc := range allPlatforms {
		path1 := "/_rk/" + apiKey + "/_p/" + tc.plat + "/" + tc.ct + "/" + tc.sub + tc.updUrl
		rec := httptest.NewRecorder()
		req := withLocalPort(httptest.NewRequest(http.MethodGet, path1, nil), 8601)
		req.Header.Set("Device-Id", "dual_dev_0123456789abcdef")
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("unified route %s want 200, got %d body=%s", path1, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Relay-Platform"); got != tc.plat {
			t.Fatalf("unified route %s X-Relay-Platform=%q want %q", path1, got, tc.plat)
		}
		if got := rec.Header().Get("X-Relay-Client"); got != tc.ct {
			t.Fatalf("unified route %s X-Relay-Client=%q want %q", path1, got, tc.ct)
		}
	}

	// 7. 验证双序前缀剥离 /_rk/<key>/_p/... 与 /_p/.../_rk/<key>/... 及 RawPath 保留
	cases := []struct {
		url      string
		wantPlat string
		wantCT   string
		wantSub  string
		wantPath string
	}{
		{"/_rk/" + apiKey + "/_p/txsp/app/vv/getvinfo?vid=1", "txsp", "app", "vv", "/getvinfo"},
		{"/_p/txsp/tv/vv/_rk/" + apiKey + "/getvinfo?vid=2", "txsp", "tv", "vv", "/getvinfo"},
		{"/_p/txsp/app/_/_rk/" + apiKey + "/__host/https/vv.video.qq.com/a%2Fb", "txsp", "app", "", "/__host/https/vv.video.qq.com/a%2Fb"},
	}
	for _, tc := range cases {
		req := withLocalPort(httptest.NewRequest(http.MethodGet, tc.url, nil), 8601)
		var k string
		var route relay.PathRoute
		for i := 0; i < 2; i++ {
			if k == "" {
				if rk := device.StripPathRelayKey(req); rk != "" {
					k = rk
					continue
				}
			}
			if route.Platform == "" {
				if pr, ok := relay.StripPathRoute(req); ok {
					route = pr
					continue
				}
			}
			break
		}
		if k != apiKey {
			t.Fatalf("case %s key=%q want %q", tc.url, k, apiKey)
		}
		if route.Platform != tc.wantPlat || route.ClientType != tc.wantCT || route.Sub != tc.wantSub {
			t.Fatalf("case %s route=%+v", tc.url, route)
		}
		if req.URL.EscapedPath() != tc.wantPath {
			t.Fatalf("case %s escapedPath=%q want %q", tc.url, req.URL.EscapedPath(), tc.wantPath)
		}
	}
}
