package relay_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"media-relay-go/internal/cache"
	"media-relay-go/internal/device"
	"media-relay-go/internal/metrics"
	"media-relay-go/internal/proxy"
	"media-relay-go/internal/relay"
	"media-relay-go/internal/store"
)

func setupSecurityEngine(t *testing.T) (*relay.Engine, *store.Store) {
	t.Helper()
	st, err := store.New(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	rg := newTestRegistry()
	dm := device.NewManager()
	pm := proxy.NewManager()
	mt := metrics.New()
	cc := cache.New(1024 * 1024)
	eng := relay.NewEngine(st, rg, dm, pm, mt, cc)
	eng.AdminH = relay.NewAdminHandler(st, rg, pm, mt, cc)
	eng.AdminPort = 8600
	return eng, st
}

func withLocalPort(r *http.Request, port int) *http.Request {
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
}

func TestAllEndpointsRequireAuthAndPreventPrivilegeEscalation(t *testing.T) {
	eng, st := setupSecurityEngine(t)

	var apiKey string
	st.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })
	if apiKey == "" {
		t.Fatal("expected auto-generated RelayAPIKey")
	}

	// 1. 未鉴权访问业务转发端口必须 401
	req1 := withLocalPort(httptest.NewRequest(http.MethodGet, "/getvinfo?vid=123", nil), 8611)
	w1 := httptest.NewRecorder()
	eng.ServeHTTP(w1, req1)
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth relay req, got %d", w1.Code)
	}

	// 2. 业务端口禁止越权访问管理路由 /panel 和 /relay-api/state
	req2 := withLocalPort(httptest.NewRequest(http.MethodGet, "/relay-api/state", nil), 8611)
	w2 := httptest.NewRecorder()
	eng.ServeHTTP(w2, req2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for admin route on relay port, got %d", w2.Code)
	}

	// 3. /status-api 未鉴权必须 401，带合法 X-Relay-Key 才 200
	req3 := withLocalPort(httptest.NewRequest(http.MethodGet, "/status-api", nil), 8600)
	w3 := httptest.NewRecorder()
	eng.ServeHTTP(w3, req3)
	if w3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth status-api, got %d", w3.Code)
	}
	req3ok := withLocalPort(httptest.NewRequest(http.MethodGet, "/status-api", nil), 8600)
	req3ok.Header.Set("X-Relay-Key", apiKey)
	w3ok := httptest.NewRecorder()
	eng.ServeHTTP(w3ok, req3ok)
	if w3ok.Code != http.StatusOK {
		t.Fatalf("expected 200 for authed status-api, got %d", w3ok.Code)
	}

	// 4. 普通客户端 X-Relay-Key 严禁越权调用管理员 /relay-api/settings
	req4 := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/settings", bytes.NewBufferString(`{"autoApprove":true}`)), 8600)
	req4.Header.Set("X-Relay-Key", apiKey)
	w4 := httptest.NewRecorder()
	eng.ServeHTTP(w4, req4)
	if w4.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for client key accessing admin api, got %d", w4.Code)
	}

	// 5. 管理员登录防爆破锁定（5次失败后第6次 429）
	for i := 0; i < 6; i++ {
		rl := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/login", bytes.NewBufferString(`{"password":"wrong"}`)), 8600)
		rl.RemoteAddr = "10.0.0.9:12345"
		wl := httptest.NewRecorder()
		eng.ServeHTTP(wl, rl)
		if i < 5 && wl.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, wl.Code)
		}
		if i == 5 && wl.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 6: expected 429 lockout, got %d", wl.Code)
		}
	}

	// 6. X-Relay-Platform 不可覆盖专属端口绑定平台，X-Forwarded-For 默认不可伪造 IP
	rg := newTestRegistry()
	reqCross := httptest.NewRequest(http.MethodGet, "/getvinfo", nil)
	reqCross.Header.Set("X-Relay-Platform", "other")
	reqCross.Header.Set("X-Forwarded-For", "1.2.3.4")
	reqCross.RemoteAddr = "192.168.5.94:5555"
	ad, _, _, _ := rg.Resolve(reqCross, 8611)
	if ad.ID() != "txsp" {
		t.Fatalf("port 8611 should stay locked to txsp, got %s", ad.ID())
	}
	if gotIP := device.ClientIP(reqCross); gotIP != "192.168.5.94" {
		t.Fatalf("XFF should not spoof ip when TRUST_PROXY unset, got %s", gotIP)
	}

	// 8. 路径前缀 /_rk/<key>/... 鉴权与剥离测试，且严禁绕过管理路由隔离
	reqPathBypass := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/relay-api/state", nil), 8600)
	wPathBypass := httptest.NewRecorder()
	eng.ServeHTTP(wPathBypass, reqPathBypass)
	if wPathBypass.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for admin route behind /_rk prefix, got %d", wPathBypass.Code)
	}

	reqPathBadKey := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/wrongkey/getvinfo?vid=123", nil), 8611)
	wPathBadKey := httptest.NewRecorder()
	eng.ServeHTTP(wPathBadKey, reqPathBadKey)
	if wPathBadKey.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad /_rk key, got %d", wPathBadKey.Code)
	}

	// 验证合法 /_rk/<key>/device/report 能剥离前缀并进入正常业务流程（命中 telemetry 阻断返回 200 ok）
	reqPathOK := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/device/report?guid=abc", nil), 8611)
	wPathOK := httptest.NewRecorder()
	eng.ServeHTTP(wPathOK, reqPathOK)
	if wPathOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid /_rk path key, got %d (%s)", wPathOK.Code, wPathOK.Body.String())
	}
	if reqPathOK.URL.Path != "/device/report" {
		t.Fatalf("expected stripped path /device/report, got %s", reqPathOK.URL.Path)
	}

	// 9. RequireAPIKey+AutoApprove 组合下，严禁未携带 Key 的陌生强/弱设备自动提权绕过 401
	st.Write(func(db *store.DB) {
		db.RequireAPIKey = true
		db.AutoApprove = true
	})
	reqUnauthWeak := withLocalPort(httptest.NewRequest(http.MethodGet, "/checktime?otype=ojson", nil), 8617)
	reqUnauthWeak.RemoteAddr = "192.168.5.200:12345"
	wUnauthWeak := httptest.NewRecorder()
	eng.ServeHTTP(wUnauthWeak, reqUnauthWeak)
	if wUnauthWeak.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth weak req even with AutoApprove=true, got %d", wUnauthWeak.Code)
	}
	reqUnauthStrong := withLocalPort(httptest.NewRequest(http.MethodPost, "/getvinfo", bytes.NewBufferString("guid=attacker1234567890&vid=x")), 8617)
	reqUnauthStrong.RemoteAddr = "192.168.5.201:12345"
	wUnauthStrong := httptest.NewRecorder()
	eng.ServeHTTP(wUnauthStrong, reqUnauthStrong)
	if wUnauthStrong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth new strong guid with AutoApprove=true, got %d", wUnauthStrong.Code)
	}
	// 但先通过 /_rk/<key> 授权的强设备 (guid=trusted12345678)，随后可通过 POST body 中的 guid 访问原生短路径 /device/report
	reqGrant := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/device/report?guid=trusted12345678", nil), 8617)
	wGrant := httptest.NewRecorder()
	eng.ServeHTTP(wGrant, reqGrant)
	if wGrant.Code != http.StatusOK {
		t.Fatalf("expected 200 granting trusted device, got %d", wGrant.Code)
	}
	reqShortTrusted := withLocalPort(httptest.NewRequest(http.MethodPost, "/device/report", bytes.NewBufferString("guid=trusted12345678")), 8617)
	wShortTrusted := httptest.NewRecorder()
	eng.ServeHTTP(wShortTrusted, reqShortTrusted)
	if wShortTrusted.Code != http.StatusOK {
		t.Fatalf("expected 200 for pre-authorized strong guid on short native path, got %d", wShortTrusted.Code)
	}
}

func TestConcurrentAccountPickAndAdminSessionsRaceFree(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	st.UpsertAccount(&store.Account{
		Platform: "txsp",
		UID:      "1001",
		Cookie:   "vqq_vusession=abc",
		Tokens:   map[string]string{"uqm": "1"},
		Valid:    true,
	})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				acc := st.PickAccount("txsp", "app", nil)
				if acc != nil {
					acc.Tokens["mutated"] = "safe" // 修改深拷贝不应与原 map 竞态
				}
				r := withLocalPort(httptest.NewRequest(http.MethodGet, "/relay-api/state", nil), 8600)
				w := httptest.NewRecorder()
				eng.ServeHTTP(w, r)
			}
		}()
	}
	wg.Wait()
}

func TestAdBlockingAndResponseScrub(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })

	// 腾讯视频/云视听极光纯贴片广告路径直返空广告 XML/JSON
	reqAd := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/livemsg?vid=123&otype=json", nil), 8611)
	wAd := httptest.NewRecorder()
	eng.ServeHTTP(wAd, reqAd)
	if wAd.Code != http.StatusOK || !strings.Contains(wAd.Body.String(), `"adlist":[]`) {
		t.Fatalf("expected empty ad json for /livemsg, got %d %s", wAd.Code, wAd.Body.String())
	}
}

func TestRelayStripsXVerityAndSetCookieHeaders(t *testing.T) {
	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Verity", "3c178cb4d452efbf03de0fd1db8287a5")
		w.Header().Set("Set-Cookie", "vip_session=secret123; Path=/")
		if strings.HasPrefix(r.URL.Path, "/getvinfo") {
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"s":"o","em":0}`))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("raw-stream-bytes"))
	}))
	defer upSrv.Close()
	upAddr := upSrv.Listener.Addr().String()

	connectProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		dst, err := net.Dial("tcp", upAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			dst.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			dst.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { defer dst.Close(); defer conn.Close(); _, _ = io.Copy(dst, conn) }()
		go func() { defer dst.Close(); defer conn.Close(); _, _ = io.Copy(conn, dst) }()
	}))
	defer connectProxy.Close()

	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Write(func(db *store.DB) {
		apiKey = db.RelayAPIKey
		u, _ := url.Parse(connectProxy.URL)
		db.Proxies["default"] = store.ProxyRegionConfig{Enabled: true, URL: u.String()}
	})

	// 1. 缓冲响应路径 (JSON + stealth ScrubResponse) 必须剥除 X-Verity 与 Set-Cookie
	reqBuf := withLocalPort(httptest.NewRequest(http.MethodGet, "/_rk/"+apiKey+"/getvinfo?guid=TXSP_GUID_V1", nil), 8611)
	wBuf := httptest.NewRecorder()
	eng.ServeHTTP(wBuf, reqBuf)
	if wBuf.Code != http.StatusOK || wBuf.Header().Get("X-Verity") != "" || wBuf.Header().Get("Set-Cookie") != "" {
		t.Fatalf("buffered path failed to strip X-Verity/Set-Cookie: code=%d headers=%v", wBuf.Code, wBuf.Header())
	}

	// 2. 流式响应路径 (POST + application/octet-stream) 亦须剥除 X-Verity 与 Set-Cookie
	reqStream := withLocalPort(httptest.NewRequest(http.MethodPost, "/_rk/"+apiKey+"/trpc.txsp.stream/play?guid=TXSP_GUID_V1", bytes.NewBufferString("q=1")), 8611)
	wStream := httptest.NewRecorder()
	eng.ServeHTTP(wStream, reqStream)
	if wStream.Code != http.StatusOK || wStream.Header().Get("X-Verity") != "" || wStream.Header().Get("Set-Cookie") != "" || wStream.Body.String() != "raw-stream-bytes" {
		t.Fatalf("stream path failed to strip X-Verity/Set-Cookie: code=%d body=%q headers=%v", wStream.Code, wStream.Body.String(), wStream.Header())
	}
}
