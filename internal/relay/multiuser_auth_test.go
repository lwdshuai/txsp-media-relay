package relay_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"media-relay-go/internal/device"
	"media-relay-go/internal/relay"
	"media-relay-go/internal/store"
)

func loginAsAdmin(t *testing.T, eng *relay.Engine, st *store.Store) *http.Cookie {
	t.Helper()
	st.Write(func(db *store.DB) {
		db.AdminPassHash = store.HashPass("admin-secret-123")
	})
	req := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/login", bytes.NewBufferString(`{"password":"admin-secret-123"}`)), 8600)
	req.RemoteAddr = "127.0.0.1:40001"
	w := httptest.NewRecorder()
	eng.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "relay_sid" {
			return c
		}
	}
	t.Fatal("missing relay_sid cookie")
	return nil
}

func loginAsUser(t *testing.T, eng *relay.Engine, username, password, remoteIP string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/user/login", bytes.NewReader(body)), 8600)
	req.RemoteAddr = remoteIP + ":50001"
	w := httptest.NewRecorder()
	eng.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("user %s login failed: %d %s", username, w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "relay_uid" {
			return c
		}
	}
	t.Fatalf("missing relay_uid cookie for %s", username)
	return nil
}

func TestTxspStableDeviceIDExtraction(t *testing.T) {
	// 1. 同设备 MAC / 32 位补零 device_id / 带横杠 did 全部收敛为唯一 hw:<12hex>
	variants := []string{
		"/getvinfo?device_id=92791657581200000000000000000000",
		"/getvinfo?did=927916575812",
		"/getvinfo?did=92-79-16-57-58-12",
		"/getvinfo?mac=92:79:16:57:58:12",
	}
	for _, u := range variants {
		rv := httptest.NewRequest(http.MethodGet, u, nil)
		idv, wv := device.ExtractDeviceIDWithBody(rv, nil)
		if wv || idv != "hw:927916575812" {
			t.Fatalf("expected hw:927916575812 for %s, got id=%q weak=%v", u, idv, wv)
		}
	}

	// 2. OS 与机型识别（Android TV / Android / iOS / 鸿蒙 HarmonyOS）
	osCases := []struct {
		ua, ct, wantOS, wantModel string
	}{
		{"Dalvik/2.1.0 (Linux; U; Android 12; V2304A Build/W528JS) okhttp", "tv", "Android TV", "V2304A"},
		{"Dalvik%2F2.1.0+%28Linux%3B+U%3B+Android+15%3B+23049RAD8C+Build%2FAQ3A.250226.002%29", "app", "Android", "23049RAD8C"},
		{"Mozilla/5.0 (Linux; Android 15; 25113PN0EC Build/AQ3A) AppleWebKit", "app", "Android", "25113PN0EC"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile", "app", "iOS", "iPhone"},
		{"Mozilla/5.0 (Phone; OpenHarmony 5.0) ArkWeb/4.1", "app", "鸿蒙 HarmonyOS", ""},
		{"Ark/5.0 (OpenHarmony-6.0.0.44(Beta2);BRE-AL80) qqlive", "app", "鸿蒙 HarmonyOS", "BRE-AL80"},
		{"Mozilla/5.0 (TV; HarmonyOS 4.0) ArkWeb/4.1", "tv", "鸿蒙 TV", ""},
	}
	for _, tc := range osCases {
		gotOS, gotMod := device.DetectDeviceOSAndModel(tc.ua, tc.ct)
		if gotOS != tc.wantOS || gotMod != tc.wantModel {
			t.Fatalf("OS detect mismatch for %q: got (%q,%q), want (%q,%q)", tc.ua, gotOS, gotMod, tc.wantOS, tc.wantModel)
		}
	}
	if gotOS, _ := device.DetectDeviceOSAndModelWithID("x-relay-device:hm_5b98b7e8a1cb5138b85d7d96479fefd2", "libcurl-agent/1.0", "app"); gotOS != "鸿蒙 HarmonyOS" {
		t.Fatalf("DetectDeviceOSAndModelWithID(hm_*, libcurl-agent) = %q, want 鸿蒙 HarmonyOS", gotOS)
	}

	// 3. 腾讯视频跨接口稳定性：Header Qimei36 优先级高于 Query/Body 临时 guid；/batchvinfo 嵌套表单同步抽出
	txTrial := httptest.NewRequest(http.MethodGet, "/i-tvbin/pay/trial_act?guid=8C49377AF80811F191697C8C09268FCA", nil)
	txTrial.Header.Set("Qimei36", "80e552bd47a8d074ab9c53ae100015f1ac0f")
	txJgauthBody := []byte(`{"guid":"8C49377AF80811F191697C8C09268FCA","cid":"abc"}`)
	txJgauth := httptest.NewRequest(http.MethodPost, "/boss/jgauth", bytes.NewReader(txJgauthBody))
	txJgauth.Header.Set("Qimei36", "80e552bd47a8d074ab9c53ae100015f1ac0f")
	idTx1, wTx1 := device.ExtractDeviceIDWithBody(txTrial, nil)
	idTx2, wTx2 := device.ExtractDeviceIDWithBody(txJgauth, txJgauthBody)
	if wTx1 || wTx2 || idTx1 != "qimei36:80e552bd47a8d074ab9c53ae100015f1ac0f" || idTx1 != idTx2 {
		t.Fatalf("txsp tv qimei36 unification failed: (%q,%v) vs (%q,%v)", idTx1, wTx1, idTx2, wTx2)
	}
	txBatchBody := []byte(`{"no_filter_err":0,"requests":{"__k":"spptype=4&qimei=8ff996b213bd4fb2fc08ba8e10001f71ac09&guid=9298eedef3b411f191697c8c09268fca"}}`)
	txBatch := httptest.NewRequest(http.MethodPost, "/batchvinfo", bytes.NewReader(txBatchBody))
	idBatch, wBatch := device.ExtractDeviceIDWithBody(txBatch, txBatchBody)
	if wBatch || idBatch != "qimei36:8ff996b213bd4fb2fc08ba8e10001f71ac09" {
		t.Fatalf("txsp /batchvinfo nested extraction failed: id=%q weak=%v", idBatch, wBatch)
	}

	// 4. 同设备不同端别 (txsp:app vs txsp:tv) 作用域隔离，严禁互相篡改或越权继承授权
	tmpSt, err := store.New(t.TempDir() + "/scope.json")
	if err != nil {
		t.Fatal(err)
	}
	tmpSt.Write(func(db *store.DB) {
		db.EnforceDeviceAuth = true
	})
	dm := device.NewManager()
	rTxApp := httptest.NewRequest(http.MethodPost, "/getvinfo", nil)
	rTxApp.Header.Set("Qimei36", "8ff996b213bd4fb2fc08ba8e10001f71ac09")
	dTxApp, _ := dm.TouchWithOptions(tmpSt, rTxApp, nil, "txsp", "app", true, true)
	tmpSt.Write(func(db *store.DB) {
		for _, d := range db.Devices {
			if d.ID == dTxApp.ID {
				d.Status = "ok"
				d.OwnerUserID = "u_txsp_only"
			}
		}
	})
	rTxTV := httptest.NewRequest(http.MethodGet, "/getvinfo", nil)
	rTxTV.Header.Set("Qimei", "8ff996b213bd4fb2fc08ba8e10001f71ac09")
	dTxTVNoPlay, _ := dm.TouchWithOptions(tmpSt, rTxTV, nil, "txsp", "tv", true, false)
	if dTxTVNoPlay.Status == "ok" || dTxTVNoPlay.OwnerUserID != "" {
		t.Fatalf("cross-client non-play request inherited txsp:app auth: %+v", dTxTVNoPlay)
	}
	dTxTVPlay, _ := dm.TouchWithOptions(tmpSt, rTxTV, nil, "txsp", "tv", true, true)
	if dTxTVPlay.ID == dTxApp.ID || dTxTVPlay.Status != "pending" {
		t.Fatalf("expected isolated pending device for txsp:tv, got %+v (app=%+v)", dTxTVPlay, dTxApp)
	}
	tmpSt.Read(func(db *store.DB) {
		if len(db.Devices) != 2 {
			t.Fatalf("expected 2 isolated device rows, got %d", len(db.Devices))
		}
		if db.Devices[0].Platform != "txsp" || db.Devices[0].Status != "ok" {
			t.Fatalf("txsp:app row corrupted by txsp:tv: %+v", db.Devices[0])
		}
	})
}

func TestMultiUserIsolationQuotaUnlimitedUnbindAndAntiIDOR(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })
	adminCookie := loginAsAdmin(t, eng, st)

	// 1. 管理员开启多用户设备授权门控，并创建用户 A (txsp:tv=1, txsp:app=-1无限) 与用户 B (txsp:tv=1)
	setReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/settings", bytes.NewBufferString(`{"enforceDeviceAuth":true,"pendingMatchMode":"exact_ip","pendingWindowMin":15}`)), 8600)
	setReq.AddCookie(adminCookie)
	sw := httptest.NewRecorder()
	eng.ServeHTTP(sw, setReq)
	if sw.Code != http.StatusOK {
		t.Fatalf("settings failed: %d", sw.Code)
	}

	createUser := func(username, pass string, quotas map[string]int) string {
		b, _ := json.Marshal(map[string]any{
			"username": username,
			"password": pass,
			"enabled":  true,
			"quotas":   quotas,
		})
		r := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/upsert", bytes.NewReader(b)), 8600)
		r.AddCookie(adminCookie)
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("create user %s failed: %d %s", username, w.Code, w.Body.String())
		}
		var out struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.ID
	}

	uidA := createUser("alice", "alice123", map[string]int{"txsp:tv": 1, "txsp:app": -1})
	_ = createUser("bob", "bob12345", map[string]int{"txsp:tv": 1})

	// 2. 注入模拟待授权设备：
	//    - IP 113.88.1.10 (Alice 家庭网络)：2 台云视听 TV、3 台腾讯视频 App、1 台未开通的其他 TV
	//    - IP 220.181.2.20 (Bob 家庭网络)：1 台云视听 TV
	now := time.Now().UnixMilli()
	st.Write(func(db *store.DB) {
		db.Devices = []*store.Device{
			{ID: "guid:alice-tv-1", Platform: "txsp", ClientType: "tv", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:alice-tv-2", Platform: "txsp", ClientType: "tv", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:alice-app-1", Platform: "txsp", ClientType: "app", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:alice-app-2", Platform: "txsp", ClientType: "app", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:alice-app-3", Platform: "txsp", ClientType: "app", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:alice-unopened", Platform: "other", ClientType: "tv", IP: "113.88.1.10", Status: "pending", LastSeen: now},
			{ID: "guid:bob-tv-1", Platform: "txsp", ClientType: "tv", IP: "220.181.2.20", Status: "pending", LastSeen: now},
		}
	})

	aliceCookie := loginAsUser(t, eng, "alice", "alice123", "113.88.1.10")
	bobCookie := loginAsUser(t, eng, "bob", "bob12345", "220.181.2.20")

	// 3. 越权测试：普通用户 Cookie 访问管理员接口一律 401；业务端口访问 /user 一律 403
	for _, path := range []string{"/relay-api/state", "/relay-api/settings", "/relay-api/admin/user/upsert", "/relay-api/device/status"} {
		r := withLocalPort(httptest.NewRequest(http.MethodGet, path, nil), 8600)
		r.AddCookie(aliceCookie)
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when user accesses admin route %s, got %d", path, w.Code)
		}
	}
	rRelayPortUser := withLocalPort(httptest.NewRequest(http.MethodGet, "/user", nil), 8611)
	wRelayPortUser := httptest.NewRecorder()
	eng.ServeHTTP(wRelayPortUser, rRelayPortUser)
	if wRelayPortUser.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /user on business relay port, got %d", wRelayPortUser.Code)
	}

	// 3b. 局域网同段与回环扫描兼容性测试（exact_ip 模式下，私网同 /24 或本机回环也应匹配；公网与私网/跨公网必须拒绝）
	if !device.MatchPendingNetwork("192.168.5.94", "192.168.5.93", "exact_ip") {
		t.Fatal("expected same LAN /24 private IPs to match even in exact_ip mode")
	}
	if !device.MatchPendingNetwork("192.168.5.94", "127.0.0.1", "exact_ip") {
		t.Fatal("expected loopback user to see local LAN pending devices")
	}
	if device.MatchPendingNetwork("192.168.5.94", "113.88.1.10", "exact_ip") || device.MatchPendingNetwork("113.88.1.10", "113.88.1.11", "exact_ip") {
		t.Fatal("public/cross-network exact_ip isolation must stay strictly enforced")
	}

	// 4. 隔离测试：Alice 拉取 /relay-api/user/me 仅能看到自己公网 IP 且已开通平台的 5 台待授权设备，且不暴露公网 IP 与设备前缀
	meReq := withLocalPort(httptest.NewRequest(http.MethodGet, "/relay-api/user/me", nil), 8600)
	meReq.RemoteAddr = "113.88.1.10:51111"
	meReq.AddCookie(aliceCookie)
	meW := httptest.NewRecorder()
	eng.ServeHTTP(meW, meReq)
	if meW.Code != http.StatusOK {
		t.Fatalf("alice /me failed: %d %s", meW.Code, meW.Body.String())
	}
	var meResp struct {
		PendingDevices []struct {
			ID       string `json:"id"`
			MaskedID string `json:"maskedId"`
		} `json:"pendingDevices"`
	}
	_ = json.Unmarshal(meW.Body.Bytes(), &meResp)
	if len(meResp.PendingDevices) != 5 {
		t.Fatalf("expected 5 pending devices for alice, got %d (%s)", len(meResp.PendingDevices), meW.Body.String())
	}
	for _, d := range meResp.PendingDevices {
		if strings.Contains(d.ID, "guid:") || strings.Contains(d.MaskedID, ":") {
			t.Fatalf("device prefix leaked in /me response: %+v", d)
		}
		if d.ID == device.OpaqueDeviceRef("guid:bob-tv-1") || d.ID == device.OpaqueDeviceRef("guid:alice-unopened") {
			t.Fatalf("isolation leak! alice saw forbidden device %s", d.ID)
		}
	}
	if strings.Contains(meW.Body.String(), `"publicIp"`) || strings.Contains(meW.Body.String(), `"clientIp"`) {
		t.Fatalf("publicIp/clientIp should not be returned in /user/me response: %s", meW.Body.String())
	}

	// 5. IDOR 越权绑定攻击：Alice 尝试绑定 Bob 网络下的 guid:bob-tv-1 必须 403
	bindReq := func(cookie *http.Cookie, ip, devID, note string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"id": devID, "note": note})
		r := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/user/device/bind", bytes.NewReader(b)), 8600)
		r.RemoteAddr = ip + ":52222"
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, r)
		return w
	}
	if w := bindReq(aliceCookie, "113.88.1.10", "guid:bob-tv-1", "steal"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-IP IDOR bind, got %d", w.Code)
	}
	// 未开通平台 other:tv 也必须 403
	if w := bindReq(aliceCookie, "113.88.1.10", "guid:alice-unopened", "no-quota"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unopened platform bind, got %d", w.Code)
	}

	// 6. 配额限制与自助解绑释放名额：txsp:tv 名额=1，第 1 台成功，第 2 台 403，解绑第 1 台后第 2 台成功
	if w := bindReq(aliceCookie, "113.88.1.10", "guid:alice-tv-1", "客厅电视"); w.Code != http.StatusOK {
		t.Fatalf("bind alice-tv-1 failed: %d %s", w.Code, w.Body.String())
	}
	if w := bindReq(aliceCookie, "113.88.1.10", "guid:alice-tv-2", "卧室电视"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when txsp:tv quota (1) exceeded, got %d", w.Code)
	}

	// IDOR 越权解绑攻击：Bob 尝试解绑 Alice 的 guid:alice-tv-1 必须 403
	unbindReq := func(cookie *http.Cookie, ip, devID string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"id": devID})
		r := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/user/device/unbind", bytes.NewReader(b)), 8600)
		r.RemoteAddr = ip + ":53333"
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, r)
		return w
	}
	if w := unbindReq(bobCookie, "220.181.2.20", "guid:alice-tv-1"); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when bob attempts to unbind alice device, got %d", w.Code)
	}

	// Alice 自己解绑后，成功绑定第 2 台
	if w := unbindReq(aliceCookie, "113.88.1.10", "guid:alice-tv-1"); w.Code != http.StatusOK {
		t.Fatalf("alice unbind failed: %d %s", w.Code, w.Body.String())
	}
	if w := bindReq(aliceCookie, "113.88.1.10", "guid:alice-tv-2", "卧室电视"); w.Code != http.StatusOK {
		t.Fatalf("bind alice-tv-2 after unbind failed: %d %s", w.Code, w.Body.String())
	}

	// 7. 无限额度 (-1) 测试：txsp:app 连续绑定 3 台全部成功
	for _, id := range []string{"guid:alice-app-1", "guid:alice-app-2", "guid:alice-app-3"} {
		if w := bindReq(aliceCookie, "113.88.1.10", id, "手机"); w.Code != http.StatusOK {
			t.Fatalf("unlimited quota bind %s failed: %d %s", id, w.Code, w.Body.String())
		}
	}

	// 8. 授权校验与硬阻断测试：已绑定的 alice-tv-2 放行，未绑定的 alice-tv-1 在取流接口直接 403 硬阻断
	st.Read(func(db *store.DB) {
		var d1, d2 *store.Device
		for _, d := range db.Devices {
			if d.ID == "guid:alice-tv-1" {
				d1 = d
			}
			if d.ID == "guid:alice-tv-2" {
				d2 = d
			}
		}
		if store.IsDeviceAuthorizedForPlay(db, d1, "txsp", "tv", time.Now().UnixMilli()) {
			t.Fatal("unbound device alice-tv-1 should NOT be authorized")
		}
		if !store.IsDeviceAuthorizedForPlay(db, d2, "txsp", "tv", time.Now().UnixMilli()) {
			t.Fatal("bound device alice-tv-2 should be authorized")
		}
	})
	hardBlockReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/_rk/"+apiKey+"/_p/txsp/tv/_/getvinfo", bytes.NewBufferString("guid=alice-tv-1&vid=test")), 8611)
	hardBlockReq.RemoteAddr = "113.88.1.10:54444"
	hardBlockW := httptest.NewRecorder()
	eng.ServeHTTP(hardBlockW, hardBlockReq)
	if hardBlockW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 hard block for unauthorized device on playurl, got %d (%s)", hardBlockW.Code, hardBlockW.Body.String())
	}

	// 9. 管理员删除 Alice -> Alice 旧会话立刻 401，且其名下所有设备被自动回收为 pending
	delBody, _ := json.Marshal(map[string]string{"id": uidA})
	delReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/delete", bytes.NewReader(delBody)), 8600)
	delReq.AddCookie(adminCookie)
	delW := httptest.NewRecorder()
	eng.ServeHTTP(delW, delReq)
	if delW.Code != http.StatusOK {
		t.Fatalf("admin delete user failed: %d", delW.Code)
	}
	meAfter := withLocalPort(httptest.NewRequest(http.MethodGet, "/relay-api/user/me", nil), 8600)
	meAfter.AddCookie(aliceCookie)
	meAfterW := httptest.NewRecorder()
	eng.ServeHTTP(meAfterW, meAfter)
	if meAfterW.Code != http.StatusUnauthorized {
		t.Fatalf("deleted user session should be revoked (401), got %d", meAfterW.Code)
	}
	st.Read(func(db *store.DB) {
		for _, d := range db.Devices {
			if d.ID == "guid:alice-tv-2" && (d.Status != "pending" || d.OwnerUserID != "") {
				t.Fatalf("deleted user's device should be reclaimed, got status=%s owner=%s", d.Status, d.OwnerUserID)
			}
		}
	})
}

func TestQuotaDownscaleGhostDeviceAndAccountDelete(t *testing.T) {
	// 管理员缩减配额自动回收超额设备 + /device/status 转 pending 清空 OwnerUserID 防幽灵设备
	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })
	adminCookie := loginAsAdmin(t, eng, st)

	setReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/settings", bytes.NewBufferString(`{"enforceDeviceAuth":true}`)), 8600)
	setReq.AddCookie(adminCookie)
	eng.ServeHTTP(httptest.NewRecorder(), setReq)

	_ = apiKey
	upBody, _ := json.Marshal(map[string]any{
		"username": "charlie",
		"password": "charlie123",
		"enabled":  true,
		"quotas":   map[string]int{"txsp:app": 3},
	})
	upReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/upsert", bytes.NewReader(upBody)), 8600)
	upReq.AddCookie(adminCookie)
	upW := httptest.NewRecorder()
	eng.ServeHTTP(upW, upReq)
	var upOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(upW.Body.Bytes(), &upOut)
	uidC := upOut.ID

	now := time.Now().UnixMilli()
	st.Write(func(db *store.DB) {
		db.Devices = append(db.Devices,
			&store.Device{ID: "guid:c-dev-1", Platform: "txsp", ClientType: "app", IP: "192.168.5.94", Status: "ok", OwnerUserID: uidC, AuthorizedAt: now - 3000, LastSeen: now},
			&store.Device{ID: "guid:c-dev-2", Platform: "txsp", ClientType: "app", IP: "192.168.5.94", Status: "ok", OwnerUserID: uidC, AuthorizedAt: now - 2000, LastSeen: now},
			&store.Device{ID: "guid:c-dev-3", Platform: "txsp", ClientType: "app", IP: "192.168.5.94", Status: "ok", OwnerUserID: uidC, AuthorizedAt: now - 1000, LastSeen: now},
		)
	})

	// 将配额从 3 下调到 1 -> 仅最早的 c-dev-1 保留 ok，c-dev-2 与 c-dev-3 自动回收为 pending 且无归属
	downBody, _ := json.Marshal(map[string]any{
		"id":       uidC,
		"username": "charlie",
		"enabled":  true,
		"quotas":   map[string]int{"txsp:app": 1},
	})
	downReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/upsert", bytes.NewReader(downBody)), 8600)
	downReq.AddCookie(adminCookie)
	downW := httptest.NewRecorder()
	eng.ServeHTTP(downW, downReq)
	if downW.Code != http.StatusOK {
		t.Fatalf("downscale quota failed: %d %s", downW.Code, downW.Body.String())
	}
	st.Read(func(db *store.DB) {
		if got := store.CountUserBoundDevices(db, uidC, "txsp", "app"); got != 1 {
			t.Fatalf("expected 1 remaining bound device after quota downscale, got %d", got)
		}
		for _, d := range db.Devices {
			if d.ID == "guid:c-dev-1" && (d.Status != "ok" || d.OwnerUserID != uidC) {
				t.Fatalf("earliest device c-dev-1 should remain bound, got %+v", d)
			}
			if (d.ID == "guid:c-dev-2" || d.ID == "guid:c-dev-3") && (d.Status != "pending" || d.OwnerUserID != "") {
				t.Fatalf("excess device %s should be reclaimed to clean pending, got %+v", d.ID, d)
			}
		}
	})

	// 管理员将 c-dev-1 状态设为 pending（即使未传 unbind=true 且传入了旧 ownerUserId），后端也必须清空 OwnerUserID，防止变成幽灵设备
	stBody, _ := json.Marshal(map[string]any{"id": "guid:c-dev-1", "status": "pending", "ownerUserId": uidC})
	stReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/device/status", bytes.NewReader(stBody)), 8600)
	stReq.AddCookie(adminCookie)
	stW := httptest.NewRecorder()
	eng.ServeHTTP(stW, stReq)
	if stW.Code != http.StatusOK {
		t.Fatalf("set pending failed: %d %s", stW.Code, stW.Body.String())
	}
	st.Read(func(db *store.DB) {
		for _, d := range db.Devices {
			if d.ID == "guid:c-dev-1" && d.OwnerUserID != "" {
				t.Fatalf("ghost device bug: pending device retained OwnerUserID=%q", d.OwnerUserID)
			}
		}
	})

	// 5. /relay-api/account/delete 删除账号并清理设备 AccID 引用
	acc := st.UpsertAccount(&store.Account{Platform: "txsp", Name: "temp-vip", UID: "u999", Cookie: "ck=1", Valid: true, VIP: true})
	st.Write(func(db *store.DB) {
		for _, d := range db.Devices {
			if d.ID == "guid:c-dev-1" {
				d.AccID = acc.ID
			}
		}
	})
	delAccBody, _ := json.Marshal(map[string]string{"id": acc.ID})
	delAccReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/account/delete", bytes.NewReader(delAccBody)), 8600)
	delAccReq.AddCookie(adminCookie)
	delAccW := httptest.NewRecorder()
	eng.ServeHTTP(delAccW, delAccReq)
	if delAccW.Code != http.StatusOK {
		t.Fatalf("delete account failed: %d %s", delAccW.Code, delAccW.Body.String())
	}
	st.Read(func(db *store.DB) {
		for _, a := range db.Accounts {
			if a.ID == acc.ID {
				t.Fatalf("account %s still exists after delete", acc.ID)
			}
		}
		for _, d := range db.Devices {
			if d.ID == "guid:c-dev-1" && d.AccID != "" {
				t.Fatalf("device sticky AccID not cleared after account delete: %q", d.AccID)
			}
		}
	})

	// 6. 高并发 SnapshotConfig / CheckDeviceAuthorizedForPlay / Write 竞态压力测试
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				snap := st.SnapshotConfig()
				_ = snap.Proxies["default"]
				_ = st.CheckDeviceAuthorizedForPlay(&store.Device{ID: "guid:c-dev-1", Status: "ok", OwnerUserID: uidC}, "txsp", "app", time.Now().UnixMilli())
				if idx%2 == 0 {
					st.Write(func(db *store.DB) {
						db.Proxies["default"] = store.ProxyRegionConfig{Enabled: j%2 == 0}
					})
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestAccountUserBatchToggleAndPlatformOSAccessControl(t *testing.T) {
	eng, st := setupSecurityEngine(t)
	var apiKey string
	st.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })
	adminCookie := loginAsAdmin(t, eng, st)

	// 1. VIP 账号单条禁用与批量启用：禁用后 PickAccount 必须跳过
	acc := st.UpsertAccount(&store.Account{
		Platform: "txsp", ClientScope: "both", Name: "svip_main", UID: "u1", Cookie: "vuserid=1", Valid: true, VIP: true,
	})
	if got := st.PickAccount("txsp", "tv", nil); got == nil || got.ID != acc.ID {
		t.Fatalf("expected active account picked, got %+v", got)
	}
	togBody, _ := json.Marshal(map[string]any{"id": acc.ID, "disabled": true})
	togReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/account/toggle", bytes.NewReader(togBody)), 8600)
	togReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, togReq); return w.Code }() != http.StatusOK {
		t.Fatalf("account toggle disable failed")
	}
	if got := st.PickAccount("txsp", "tv", nil); got != nil {
		t.Fatalf("disabled account must not be picked, got %+v", got)
	}
	batchAccBody, _ := json.Marshal(map[string]any{"ids": []string{acc.ID}, "action": "enable"})
	batchAccReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/account/batch", bytes.NewReader(batchAccBody)), 8600)
	batchAccReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, batchAccReq); return w.Code }() != http.StatusOK {
		t.Fatalf("account batch enable failed")
	}
	if got := st.PickAccount("txsp", "tv", nil); got == nil || got.ID != acc.ID {
		t.Fatalf("re-enabled account should be picked again, got %+v", got)
	}

	// 2. 用户批量禁用立刻踢下线，批量启用后恢复
	mkUser := func(name string) string {
		b, _ := json.Marshal(map[string]any{"username": name, "password": "password123", "enabled": true, "quotas": map[string]int{"txsp:tv": 1}})
		r := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/upsert", bytes.NewReader(b)), 8600)
		r.AddCookie(adminCookie)
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, r)
		var out struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.ID
	}
	u1 := mkUser("batch_u1")
	u2 := mkUser("batch_u2")
	u1Ck := loginAsUser(t, eng, "batch_u1", "password123", "113.88.1.10")
	u2Ck := loginAsUser(t, eng, "batch_u2", "password123", "113.88.1.10")

	disUsersBody, _ := json.Marshal(map[string]any{"ids": []string{u1, u2}, "action": "disable"})
	disUsersReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/batch", bytes.NewReader(disUsersBody)), 8600)
	disUsersReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, disUsersReq); return w.Code }() != http.StatusOK {
		t.Fatalf("user batch disable failed")
	}
	for _, ck := range []*http.Cookie{u1Ck, u2Ck} {
		mr := withLocalPort(httptest.NewRequest(http.MethodGet, "/relay-api/user/me", nil), 8600)
		mr.AddCookie(ck)
		mw := httptest.NewRecorder()
		eng.ServeHTTP(mw, mr)
		if mw.Code != http.StatusUnauthorized {
			t.Fatalf("disabled user session must be revoked (401), got %d", mw.Code)
		}
	}
	enUsersBody, _ := json.Marshal(map[string]any{"ids": []string{u1, u2}, "action": "enable"})
	enUsersReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/admin/user/batch", bytes.NewReader(enUsersBody)), 8600)
	enUsersReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, enUsersReq); return w.Code }() != http.StatusOK {
		t.Fatalf("user batch enable failed")
	}
	u1CkNew := loginAsUser(t, eng, "batch_u1", "password123", "113.88.1.10")

	// 3. 平台×端别禁用（禁用 txsp:tv，保持 txsp:app 开放）
	accUpBody, _ := json.Marshal(map[string]any{
		"setRoutes": map[string]bool{"txsp:tv": true},
	})
	accUpReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/access/update", bytes.NewReader(accUpBody)), 8600)
	accUpReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, accUpReq); return w.Code }() != http.StatusOK {
		t.Fatalf("access update routes failed")
	}

	// HTTP 引擎：txsp:tv 被 403 拦截
	rTxTV := withLocalPort(httptest.NewRequest(http.MethodPost, "/_rk/"+apiKey+"/_p/txsp/tv/_/getvinfo", bytes.NewBufferString("guid=dev1&vid=v1")), 8611)
	wTxTV := httptest.NewRecorder()
	eng.ServeHTTP(wTxTV, rTxTV)
	if wTxTV.Code != http.StatusForbidden || !strings.Contains(wTxTV.Body.String(), "platform client disabled") {
		t.Fatalf("expected 403 platform client disabled for txsp:tv, got %d %s", wTxTV.Code, wTxTV.Body.String())
	}

	// 用户端禁止绑定已禁用的 txsp:tv 设备
	now := time.Now().UnixMilli()
	st.Write(func(db *store.DB) {
		db.Devices = append(db.Devices, &store.Device{
			ID: "guid:disabled-tv-1", Platform: "txsp", ClientType: "tv", IP: "113.88.1.10", Status: "pending", LastSeen: now,
		})
	})
	bindBody, _ := json.Marshal(map[string]string{"id": "guid:disabled-tv-1"})
	bindReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/user/device/bind", bytes.NewReader(bindBody)), 8600)
	bindReq.RemoteAddr = "113.88.1.10:55555"
	bindReq.AddCookie(u1CkNew)
	bindW := httptest.NewRecorder()
	eng.ServeHTTP(bindW, bindReq)
	if bindW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 binding device on disabled platform route, got %d %s", bindW.Code, bindW.Body.String())
	}

	// 4. 操作系统维度禁用（禁用 harmony 与 ios，保持 android 与 android_tv 开放）
	osUpBody, _ := json.Marshal(map[string]any{
		"setRoutes": map[string]bool{"txsp:tv": false},
		"setOs":     map[string]bool{"harmony": true, "ios": true},
	})
	osUpReq := withLocalPort(httptest.NewRequest(http.MethodPost, "/relay-api/access/update", bytes.NewReader(osUpBody)), 8600)
	osUpReq.AddCookie(adminCookie)
	if w := httptest.NewRecorder(); func() int { eng.ServeHTTP(w, osUpReq); return w.Code }() != http.StatusOK {
		t.Fatalf("access update os failed")
	}

	// 鸿蒙请求被 403 os disabled 拦截
	rHm := withLocalPort(httptest.NewRequest(http.MethodPost, "/_rk/"+apiKey+"/_p/txsp/app/_/getvinfo", bytes.NewBufferString("vid=v1")), 8611)
	rHm.Header.Set("X-Relay-Device", "hm_abcdef0123456789abcdef0123456789")
	rHm.Header.Set("User-Agent", "Mozilla/5.0 (Phone; OpenHarmony 6.0)")
	wHm := httptest.NewRecorder()
	eng.ServeHTTP(wHm, rHm)
	if wHm.Code != http.StatusForbidden || !strings.Contains(wHm.Body.String(), "os disabled") {
		t.Fatalf("expected 403 os disabled for harmony, got %d %s", wHm.Code, wHm.Body.String())
	}

	// iOS 请求被 403 os disabled 拦截
	rIOS := withLocalPort(httptest.NewRequest(http.MethodPost, "/_rk/"+apiKey+"/_p/txsp/app/_/getvinfo", bytes.NewBufferString("vid=v1")), 8611)
	rIOS.Header.Set("Qimei36", "ios-dev-001")
	rIOS.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")
	wIOS := httptest.NewRecorder()
	eng.ServeHTTP(wIOS, rIOS)
	if wIOS.Code != http.StatusForbidden || !strings.Contains(wIOS.Body.String(), "os disabled") {
		t.Fatalf("expected 403 os disabled for ios, got %d %s", wIOS.Code, wIOS.Body.String())
	}

	// Android 手机请求不被 os disabled 误伤（未授权门控关闭或走广告桩时应返回非 os disabled）
	if cat := device.NormalizeOSCategory("Android", "app"); cat != "android" {
		t.Fatalf("expected android category, got %q", cat)
	}
	if cat := device.NormalizeOSCategory("Android TV", "tv"); cat != "android_tv" {
		t.Fatalf("expected android_tv category, got %q", cat)
	}
	if cat := device.NormalizeOSCategory("鸿蒙 HarmonyOS", "app"); cat != "harmony" {
		t.Fatalf("expected harmony category, got %q", cat)
	}
	if cat := device.NormalizeOSCategory("鸿蒙 TV", "tv"); cat != "harmony_tv" {
		t.Fatalf("expected harmony_tv category, got %q", cat)
	}
	if cat := device.NormalizeOSCategory("iPadOS", "app"); cat != "ios" {
		t.Fatalf("expected ios category, got %q", cat)
	}
}
