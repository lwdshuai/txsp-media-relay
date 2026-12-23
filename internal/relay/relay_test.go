package relay_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"media-relay-go/internal/adapters"
	"media-relay-go/internal/relay"
	"media-relay-go/internal/store"
)

func newTestRegistry() *relay.Registry {
	rg := relay.NewRegistry()
	rg.Register(adapters.NewTxspAdapter())
	return rg
}

func TestMultiPlatformRoutingAndClientType(t *testing.T) {
	rg := newTestRegistry()

	reqTxTv := httptest.NewRequest(http.MethodGet, "/getvinfo?vid=123&cKey=abc", nil)
	reqTxTv.Host = "vv.video.qq.com"
	ad, ct, sub, target := rg.Resolve(reqTxTv, 8611)
	if ad.ID() != "txsp" || ct != "tv" || sub != "vv" || target != "vv.video.qq.com" {
		t.Fatalf("unexpected txsp tv route: %s %s %s %s", ad.ID(), ct, sub, target)
	}

	reqTxApp := httptest.NewRequest(http.MethodPost, "/trpc.anywhere_door.account.Account/Refresh", nil)
	reqTxApp.Host = "i.video.qq.com"
	ad2, ct2, sub2, target2 := rg.Resolve(reqTxApp, 8614)
	if ad2.ID() != "txsp" || ct2 != "app" || sub2 != "i" || target2 != "i.video.qq.com" {
		t.Fatalf("unexpected txsp app route: %s %s %s %s", ad2.ID(), ct2, sub2, target2)
	}
}

func TestTxspPreservesCKeyAndInjectsCookie(t *testing.T) {
	tx := adapters.NewTxspAdapter()
	acc := &store.Account{
		Platform: "txsp",
		Cookie:   "vqq_vusession=pool_sess",
		Tokens:   map[string]string{"uqm": "uqm_val", "loginv": "lv_val"},
	}
	req := httptest.NewRequest(http.MethodGet, "/getvinfo?vid=abc&cKey=client_ckey_123", nil)
	req.Header.Set("Cookie", "vqq_vusession=client_old; foo=bar")
	ctx := &relay.RequestContext{
		Req:        req,
		ClientType: "tv",
		Target:     "vv.video.qq.com",
		BarePath:   "/getvinfo",
		ShareMode:  "stealth",
		Account:    acc,
	}
	fwd := tx.RewriteURL(req.URL.RequestURI(), ctx)
	if !strings.Contains(fwd, "cKey=client_ckey_123") {
		t.Fatalf("cKey should be preserved: %s", fwd)
	}
	hdr := req.Header.Clone()
	tx.RewriteHeaders(hdr, ctx)
	ck := hdr.Get("Cookie")
	if strings.Contains(ck, "client_old") || !strings.Contains(ck, "vqq_vusession=pool_sess") || !strings.Contains(ck, "uqm=uqm_val") {
		t.Fatalf("unexpected injected cookie: %s", ck)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestTxspCrossClientVIP_1080PCap_And_WebNewRefresh(t *testing.T) {
	// 1. Store 跨端兜底：TV 请求无专属 TV 账号时，自动选用普通 App/Web VIP 账号
	st, err := store.New(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	st.Write(func(db *store.DB) {
		db.Accounts = []*store.Account{
			{
				ID:          "acc_web_vip",
				Platform:    "txsp",
				ClientScope: "web",
				Valid:       true,
				Cookie:      "v_vusession=old_sess; v_vurefresh=old_ref; v_qq_com_session_lapse_time=12345",
				Tokens:      map[string]string{"tier": "vip"},
			},
		}
	})
	picked := st.PickAccount("txsp", "tv", nil)
	if picked == nil || picked.ID != "acc_web_vip" {
		t.Fatalf("expected fallback web VIP for TV, got %+v", picked)
	}

	// 2. 普通 VIP 服务 TV 时：超清 uhd 自动降档为 fhd (1080P)，保留 guid/vid/cKey 不变；SVIP 保留 uhd
	tx := adapters.NewTxspAdapter()
	req := httptest.NewRequest(http.MethodGet, "/getvinfo?vid=v123&guid=g456&cKey=ck789&defn=uhd", nil)
	ctxVIP := &relay.RequestContext{Req: req, ClientType: "tv", BarePath: "/getvinfo", Account: picked}
	rewrittenVIP := tx.RewriteURL(req.URL.RequestURI(), ctxVIP)
	if !strings.Contains(rewrittenVIP, "defn=fhd") || !strings.Contains(rewrittenVIP, "guid=g456") || !strings.Contains(rewrittenVIP, "cKey=ck789") {
		t.Fatalf("expected 1080P fhd cap preserving guid/cKey, got %s", rewrittenVIP)
	}

	svipAcc := &store.Account{ID: "acc_svip", Platform: "txsp", ClientScope: "tv", Valid: true, Cookie: "vqq_vusession=s1", Tokens: map[string]string{"tier": "svip"}}
	ctxSVIP := &relay.RequestContext{Req: req, ClientType: "tv", BarePath: "/getvinfo", Account: svipAcc}
	rewrittenSVIP := tx.RewriteURL(req.URL.RequestURI(), ctxSVIP)
	if !strings.Contains(rewrittenSVIP, "defn=uhd") {
		t.Fatalf("expected SVIP to preserve defn=uhd, got %s", rewrittenSVIP)
	}

	// 3. 验证 /boss/jgauth 与 /i-tvbin/app/playable 允许携带账号（不在 IsNoAccountPath 中跳过），并验证 v_vusession -> vqq_vusession 注入
	if !tx.IsPlayurl(req, "/i-tvbin/app/playable", "tv") || !tx.IsPlayurl(req, "/boss/jgauth", "tv") {
		t.Fatalf("expected playable and jgauth to be treated as playurl/auth")
	}
	if tx.IsNoAccountPath(req, "/boss/jgauth", "ottpauth", "tv", "stealth") {
		t.Fatalf("/boss/jgauth must not be blocked from account injection")
	}
	hdr := http.Header{}
	tx.RewriteHeaders(hdr, ctxVIP)
	if !strings.Contains(hdr.Get("Cookie"), "vqq_vusession=old_sess") {
		t.Fatalf("expected v_vusession mirrored to vqq_vusession, got %s", hdr.Get("Cookie"))
	}

	// 4. WebLoginTrpc/NewRefresh 刷新逻辑验证
	var gotURL, gotOrigin, gotReferer, gotCookie, gotBody string
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotURL = r.URL.String()
			gotOrigin = r.Header.Get("Origin")
			gotReferer = r.Header.Get("Referer")
			gotCookie = r.Header.Get("Cookie")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			resp := &http.Response{
				StatusCode: 200,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ret":0,"msg":"ok"}`)),
			}
			resp.Header.Add("Set-Cookie", "v_vusession=new_sess_999; Path=/; HttpOnly")
			resp.Header.Add("Set-Cookie", "v_vurefresh=new_ref_888; Path=/")
			return resp, nil
		}),
	}
	ok, msg := tx.RefreshAccount(t.Context(), mockClient, picked)
	if !ok {
		t.Fatalf("expected Web NewRefresh OK, got false: %s", msg)
	}
	if !strings.Contains(gotURL, "WebLoginTrpc/NewRefresh?video_appid=3000010&vversion_platform=2") ||
		gotOrigin != "https://v.qq.com" || gotReferer != "https://v.qq.com/" ||
		!strings.Contains(gotCookie, "v_vusession=old_sess") || strings.TrimSpace(gotBody) != `{"type":"qq"}` {
		t.Fatalf("unexpected Web NewRefresh call: url=%s origin=%s ref=%s cookie=%s body=%s", gotURL, gotOrigin, gotReferer, gotCookie, gotBody)
	}
	if !strings.Contains(picked.Cookie, "v_vusession=new_sess_999") || strings.Contains(picked.Cookie, "old_sess") ||
		picked.Tokens["v_vurefresh"] != "new_ref_888" {
		t.Fatalf("expected cookie & tokens updated after NewRefresh, cookie=%s tokens=%v", picked.Cookie, picked.Tokens)
	}
}

func TestUpdateStubBlocking(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Write(func(db *store.DB) {
		db.RequireAPIKey = true
		db.AutoApprove = true
		db.Proxies = map[string]store.ProxyRegionConfig{
			"default": {Enabled: true, URL: "http://127.0.0.1:1"},
		}
		apiKey = db.RelayAPIKey
	})

	const strongDevID = "tv_0123456789abcdef"

	// 1. 无 Key 访问 /__upd/ 必须先被鉴权拦截返回 401
	unauthReq := withLocalPort(httptest.NewRequest(http.MethodGet, "/__upd/version.tgpa.qq.com/check", nil), 8615)
	unauthReq.Header.Set("Device-Id", strongDevID)
	unauthRW := httptest.NewRecorder()
	eng.ServeHTTP(unauthRW, unauthReq)
	if unauthRW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without relay key on /__upd/, got %d %s", unauthRW.Code, unauthRW.Body.String())
	}

	// 2. txsp /__upd/ 前缀与主域更新路径均返回 200 JSON 无更新桩响应
	stubCases := []struct {
		name    string
		port    int
		method  string
		path    string
		body    string
		wantSub string
	}{
		{"txsp_upd", 8615, http.MethodGet, "/__upd/version.tgpa.qq.com/check", "", `"has_update":false`},
		{"txsp_load_patch", 8615, http.MethodPost, "/trpc.rconfig.task_svr.GetConfigService/NativeLoadPatch", `{}`, `"has_update":false`},
		{"txsp_tv_upgrade", 8611, http.MethodGet, "/i-tvbin/upgrade", "", `"has_update":false`},
	}

	for _, tc := range stubCases {
		var rBody *strings.Reader
		if tc.body != "" {
			rBody = strings.NewReader(tc.body)
		} else {
			rBody = strings.NewReader("")
		}
		req := withLocalPort(httptest.NewRequest(tc.method, "/_rk/"+apiKey+tc.path, rBody), tc.port)
		req.Header.Set("Device-Id", strongDevID)
		rw := httptest.NewRecorder()
		eng.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK || !strings.Contains(rw.Header().Get("Content-Type"), "application/json") || !strings.Contains(rw.Body.String(), tc.wantSub) {
			t.Fatalf("%s expected 200 JSON containing %q, got code=%d ct=%s body=%s", tc.name, tc.wantSub, rw.Code, rw.Header().Get("Content-Type"), rw.Body.String())
		}
	}
}

func TestDynamicHostAndAdPrefix(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	const strongDevID = "tv_0123456789abcdef"

	var gotHost, gotPath, gotCookie string
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotPath = r.URL.Path
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"s":"o","em":0}`))
	}))
	defer mockProxy.Close()

	var apiKey string
	st.Write(func(db *store.DB) {
		db.RequireAPIKey = true
		db.AutoApprove = true
		db.Proxies = map[string]store.ProxyRegionConfig{
			"default": {Enabled: true, URL: mockProxy.URL},
		}
		db.Accounts = append(db.Accounts, &store.Account{
			ID:       "acc_txsp_test",
			Platform: "txsp",
			VIP:      true,
			Valid:    true,
			Cookie:   "vqq_vusession=VIP_SESSION_XYZ",
		})
		apiKey = db.RelayAPIKey
	})

	// 1. SSRF 防护：非白名单外部域名不可通过 /__host/ 劫持通道回源
	ssrfReq := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/__host/https/evil.example.com/steal", nil), 8611)
	ssrfReq.Header.Set("Device-Id", strongDevID)
	ssrfRW := httptest.NewRecorder()
	eng.ServeHTTP(ssrfRW, ssrfReq)
	if ssrfRW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for untrusted /__host/ target, got %d %s", ssrfRW.Code, ssrfRW.Body.String())
	}

	// 2. 显式 /__ad/ 前缀必须在本地短路，含第三方 SDK 与 XML/VAST 路径，绝不回源
	adCases := []struct {
		path       string
		wantCTSub  string
		wantSubstr string
	}{
		{"/__ad/lives.l.qq.com/livemsg?otype=json", "application/json", `"adlist":[]`},
		{"/__ad/livep.l.qq.com/livemsg", "application/xml", `<adlist/>`},
		{"/__ad/unknown-sdk.example.com/ad/vast.xml", "application/xml", `<VAST version="2.0"/>`},
	}
	for _, tc := range adCases {
		req := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+tc.path, nil), 8611)
		req.Header.Set("Device-Id", strongDevID)
		rw := httptest.NewRecorder()
		eng.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK || !strings.Contains(rw.Header().Get("Content-Type"), tc.wantCTSub) || !strings.Contains(rw.Body.String(), tc.wantSubstr) {
			t.Fatalf("ad path %s expected 200 (%s) containing %q, got code=%d ct=%s body=%s", tc.path, tc.wantCTSub, tc.wantSubstr, rw.Code, rw.Header().Get("Content-Type"), rw.Body.String())
		}
	}

	// 3. 受信任 /__host/ 域名重写为目标 Host 与剥离后的 Path，匹配取流时正常注入票据
	infoReq := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/__host/http/vv.video.qq.com/getvinfo?vid=123", nil), 8611)
	infoReq.Header.Set("Device-Id", strongDevID)
	infoRW := httptest.NewRecorder()
	eng.ServeHTTP(infoRW, infoReq)
	if infoRW.Code != http.StatusOK || gotHost != "vv.video.qq.com" || gotPath != "/getvinfo" || !strings.Contains(gotCookie, "VIP_SESSION_XYZ") {
		t.Fatalf("expected /__host/ getvinfo forwarded to vv.video.qq.com with VIP cookie, got code=%d host=%q path=%q cookie=%q body=%s", infoRW.Code, gotHost, gotPath, gotCookie, infoRW.Body.String())
	}
}
