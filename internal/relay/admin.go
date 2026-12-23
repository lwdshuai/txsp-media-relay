package relay

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"media-relay-go/internal/cache"
	"media-relay-go/internal/device"
	"media-relay-go/internal/metrics"
	"media-relay-go/internal/proxy"
	"media-relay-go/internal/store"
)

//go:embed web/*
var WebFS embed.FS

type failState struct {
	count  int
	until  int64
	lastAt int64
}

type userSession struct {
	userID string
	exp    int64
}

type AdminHandler struct {
	Store    *store.Store
	Registry *Registry
	Egress   *proxy.Manager
	Metrics  *metrics.Metrics
	Cache    *cache.Cache

	sessMu       sync.RWMutex
	sessions     map[string]int64       // 管理员会话池 (Cookie: relay_sid)
	userSessions map[string]userSession // 普通用户会话池 (Cookie: relay_uid)，与管理员池物理隔离

	failMu     sync.Mutex
	loginFails map[string]*failState
}

func NewAdminHandler(st *store.Store, rg *Registry, pm *proxy.Manager, mt *metrics.Metrics, cc *cache.Cache) *AdminHandler {
	return &AdminHandler{
		Store:        st,
		Registry:     rg,
		Egress:       pm,
		Metrics:      mt,
		Cache:        cc,
		sessions:     make(map[string]int64),
		userSessions: make(map[string]userSession),
		loginFails:   make(map[string]*failState),
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func secureTokenHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *AdminHandler) isLocked(ip string) bool {
	now := time.Now().UnixMilli()
	a.failMu.Lock()
	defer a.failMu.Unlock()
	fs, ok := a.loginFails[ip]
	if !ok {
		return false
	}
	if fs.until > now {
		return true
	}
	if fs.until > 0 && now >= fs.until {
		delete(a.loginFails, ip)
	}
	return false
}

func (a *AdminHandler) noteFail(ip string) {
	now := time.Now().UnixMilli()
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if len(a.loginFails) > 2048 {
		staleCutoff := now - int64(15*time.Minute/time.Millisecond)
		for k, v := range a.loginFails {
			if v == nil || (v.until > 0 && now >= v.until) || (v.until == 0 && v.lastAt < staleCutoff) {
				delete(a.loginFails, k)
			}
		}
	}
	fs, ok := a.loginFails[ip]
	if !ok {
		fs = &failState{}
		a.loginFails[ip] = fs
	}
	fs.count++
	fs.lastAt = now
	if fs.count >= 5 {
		fs.until = now + int64(10*time.Minute/time.Millisecond)
	}
}

func (a *AdminHandler) clearFail(ip string) {
	a.failMu.Lock()
	delete(a.loginFails, ip)
	a.failMu.Unlock()
}

// isAuthed 仅校验管理员 Cookie (relay_sid)，严禁普通用户 Cookie (relay_uid) 或 RelayAPIKey 越权。
func (a *AdminHandler) isAuthed(r *http.Request) bool {
	c, err := r.Cookie("relay_sid")
	if err != nil || c.Value == "" {
		return false
	}
	a.sessMu.RLock()
	exp, ok := a.sessions[c.Value]
	a.sessMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().UnixMilli() >= exp {
		a.sessMu.Lock()
		delete(a.sessions, c.Value)
		a.sessMu.Unlock()
		return false
	}
	return true
}

// authedUserID 校验普通用户 Cookie (relay_uid) 并实时核验用户未被禁用/未过期。
func (a *AdminHandler) authedUserID(r *http.Request) (string, bool) {
	c, err := r.Cookie("relay_uid")
	if err != nil || c.Value == "" {
		return "", false
	}
	a.sessMu.RLock()
	sess, ok := a.userSessions[c.Value]
	a.sessMu.RUnlock()
	if !ok {
		return "", false
	}
	now := time.Now().UnixMilli()
	if now >= sess.exp {
		a.sessMu.Lock()
		delete(a.userSessions, c.Value)
		a.sessMu.Unlock()
		return "", false
	}
	valid := false
	a.Store.Read(func(db *store.DB) {
		u := store.FindUserByID(db, sess.userID)
		if u != nil && u.Enabled && (u.ExpiresAt == 0 || now <= u.ExpiresAt) {
			valid = true
		}
	})
	if !valid {
		a.sessMu.Lock()
		delete(a.userSessions, c.Value)
		a.sessMu.Unlock()
		return "", false
	}
	return sess.userID, true
}

func (a *AdminHandler) revokeUserSessions(userID string) {
	a.sessMu.Lock()
	for k, s := range a.userSessions {
		if s.userID == userID {
			delete(a.userSessions, k)
		}
	}
	a.sessMu.Unlock()
}

func (a *AdminHandler) platformDisplayName(platform string) string {
	if a.Registry != nil {
		if ad := a.Registry.Get(platform); ad != nil {
			return ad.Name()
		}
	}
	return platform
}

func (a *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/":
		http.Redirect(w, r, "/user", http.StatusFound)
		return
	case p == "/assets/vue.global.prod.js":
		b, _ := WebFS.ReadFile("web/vue.global.prod.js")
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(b)
		return
	case p == "/assets/nuxt-ui.css":
		b, _ := WebFS.ReadFile("web/nuxt-ui.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
		return
	case p == "/panel" || p == "/panel/":
		b, _ := WebFS.ReadFile("web/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
		return
	case p == "/user" || p == "/user/" || p == "/auth" || p == "/auth/":
		b, _ := WebFS.ReadFile("web/user.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
		return
	case p == "/status" || p == "/status/":
		b, _ := WebFS.ReadFile("web/status.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
		return
	case p == "/status-api":
		// 所有接口统一鉴权：需管理员 Session 或有效 RelayAPIKey
		var apiKey string
		a.Store.Read(func(db *store.DB) { apiKey = db.RelayAPIKey })
		if !a.isAuthed(r) && !device.VerifyRelayKey(r, apiKey) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		a.handleStatusAPI(w, r)
		return

	// 管理员登录/退出与兼容授权码接口
	case p == "/relay-api/login" && r.Method == http.MethodPost:
		a.handleLogin(w, r)
		return
	case p == "/relay-api/logout" && r.Method == http.MethodPost:
		a.handleAdminLogout(w, r)
		return
	case p == "/relay-api/auth-device" && r.Method == http.MethodPost:
		a.handleAuthDevice(w, r)
		return

	// 普通用户自助授权专属接口 (/relay-api/user/*)，与管理员接口物理隔离
	case p == "/relay-api/user/login" && r.Method == http.MethodPost:
		a.handleUserLogin(w, r)
		return
	case p == "/relay-api/user/logout" && r.Method == http.MethodPost:
		a.handleUserLogout(w, r)
		return
	case strings.HasPrefix(p, "/relay-api/user/"):
		uid, ok := a.authedUserID(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "请先登录用户账号"})
			return
		}
		a.handleUserAPI(w, r, uid)
		return

	// 其余所有 /relay-api/* 严格仅允许管理员 Session (relay_sid)
	case strings.HasPrefix(p, "/relay-api/"):
		if !a.isAuthed(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		a.handleAPI(w, r)
		return
	}
	http.NotFound(w, r)
}

func (a *AdminHandler) handleStatusAPI(w http.ResponseWriter, r *http.Request) {
	var authDevs, harmonyDevs, weakDevs, validAccs, totalUsers int
	day := time.Now().Format("2006-01-02")
	var todayReq, todayOK int64
	a.Store.Read(func(db *store.DB) {
		for _, d := range db.Devices {
			if d == nil {
				continue
			}
			if d.Status == "ok" {
				authDevs++
			}
			if strings.Contains(d.OSType, "鸿蒙") || strings.Contains(strings.ToLower(d.ID), "hm_") {
				harmonyDevs++
			}
			if strings.HasPrefix(strings.ToLower(d.ID), "weak:") {
				weakDevs++
			}
		}
		for _, acc := range db.Accounts {
			if acc.Valid {
				validAccs++
			}
		}
		totalUsers = len(db.Users)
		if st, ok := db.Stats[day]; ok {
			todayReq = st.Req
			todayOK = st.OK
		}
	})
	snap := a.Metrics.Snapshot()
	snap["authorizedDevices"] = authDevs
	snap["harmonyDevices"] = harmonyDevs
	snap["weakDevices"] = weakDevs
	snap["deviceIdPolicy"] = "strong_only"
	snap["validAccounts"] = validAccs
	snap["totalUsers"] = totalUsers
	snap["todayReq"] = todayReq
	snap["todayOk"] = todayOK
	snap["platforms"] = len(a.Registry.List())
	writeJSON(w, http.StatusOK, snap)
}

func (a *AdminHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := device.ClientIP(r)
	if a.isLocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，IP 已临时锁定 10 分钟"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	_ = json.Unmarshal(raw, &req)
	var expectedHash string
	a.Store.Read(func(db *store.DB) {
		expectedHash = db.AdminPassHash
	})
	gotHash := store.HashPass(req.Password)
	if len(expectedHash) == 0 || subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		a.noteFail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "密码错误"})
		return
	}
	a.clearFail(ip)
	sid := "sid_" + secureTokenHex(32)
	nowMs := time.Now().UnixMilli()
	a.sessMu.Lock()
	if len(a.sessions) > 1024 {
		for k, exp := range a.sessions {
			if nowMs >= exp {
				delete(a.sessions, k)
			}
		}
	}
	a.sessions[sid] = nowMs + int64(24*time.Hour/time.Millisecond)
	a.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "relay_sid",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AdminHandler) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("relay_sid"); err == nil && c.Value != "" {
		a.sessMu.Lock()
		delete(a.sessions, c.Value)
		a.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "relay_sid",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AdminHandler) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	ip := device.ClientIP(r)
	if a.isLocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，IP 已临时锁定 10 分钟"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	_ = json.Unmarshal(raw, &req)
	uname := strings.TrimSpace(req.Username)
	if uname == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请输入用户名和密码"})
		return
	}
	now := time.Now().UnixMilli()
	var userID, errMsg string
	var errCode int
	a.Store.Read(func(db *store.DB) {
		u := store.FindUserByUsername(db, uname)
		if u == nil {
			errCode = http.StatusUnauthorized
			errMsg = "用户名或密码错误"
			return
		}
		got := store.HashUserPass(u.Username, req.Password)
		if len(u.PassHash) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(u.PassHash)) != 1 {
			errCode = http.StatusUnauthorized
			errMsg = "用户名或密码错误"
			return
		}
		if !u.Enabled {
			errCode = http.StatusForbidden
			errMsg = "账号已被管理员禁用"
			return
		}
		if u.ExpiresAt > 0 && now > u.ExpiresAt {
			errCode = http.StatusForbidden
			errMsg = "账号已过期，请联系管理员续期"
			return
		}
		userID = u.ID
	})
	if errCode != 0 {
		if errCode == http.StatusUnauthorized {
			a.noteFail(ip)
		}
		writeJSON(w, errCode, map[string]any{"ok": false, "error": errMsg})
		return
	}
	a.clearFail(ip)
	usid := "usid_" + secureTokenHex(32)
	a.sessMu.Lock()
	if len(a.userSessions) > 1024 {
		for k, sess := range a.userSessions {
			if now >= sess.exp {
				delete(a.userSessions, k)
			}
		}
	}
	a.userSessions[usid] = userSession{
		userID: userID,
		exp:    time.Now().Add(72 * time.Hour).UnixMilli(),
	}
	a.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "relay_uid",
		Value:    usid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AdminHandler) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("relay_uid"); err == nil && c.Value != "" {
		a.sessMu.Lock()
		delete(a.userSessions, c.Value)
		a.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "relay_uid",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AdminHandler) handleUserAPI(w http.ResponseWriter, r *http.Request, uid string) {
	p := r.URL.Path
	clientIP := device.ClientIP(r)
	now := time.Now().UnixMilli()

	switch {
	case p == "/relay-api/user/me" && r.Method == http.MethodGet:
		var resp map[string]any
		a.Store.Read(func(db *store.DB) {
			u := store.FindUserByID(db, uid)
			if u == nil {
				return
			}
			matchMode := db.PendingMatchMode
			if matchMode == "" {
				matchMode = "exact_ip"
			}
			winMin := db.PendingWindowMin
			if winMin <= 0 {
				winMin = 15
			}
			winMs := int64(winMin) * 60 * 1000

			// 仅展示管理员已为该用户开通的平台/端别配额
			quotaKeys := make([]string, 0, len(u.Quotas))
			for k, limit := range u.Quotas {
				if limit > 0 || limit == -1 {
					quotaKeys = append(quotaKeys, k)
				}
			}
			sort.Strings(quotaKeys)
			quotaSummary := make([]map[string]any, 0, len(quotaKeys))
			for _, k := range quotaKeys {
				plat, ct, _ := strings.Cut(k, ":")
				used := store.CountUserBoundDevices(db, u.ID, plat, ct)
				quotaSummary = append(quotaSummary, map[string]any{
					"key":          k,
					"platform":     plat,
					"platformName": a.platformDisplayName(plat),
					"clientType":   ct,
					"limit":        u.Quotas[k], // -1 表示无限
					"used":         used,
					"disabled":     db.IsRouteDisabled(plat, ct),
				})
			}

			myDevices := make([]map[string]any, 0)
			type pendCand struct {
				d    *store.Device
				qkey string
			}
			var pendCands []pendCand
			hasPlayForKey := make(map[string]bool)
			for _, d := range db.Devices {
				if d == nil {
					continue
				}
				// 1. 本人已绑定的设备（严格过滤 OwnerUserID == uid）
				if d.OwnerUserID == u.ID && d.Status == "ok" {
					osType, model := d.OSType, d.Model
					if osType == "" || osType == "未知系统" || model == "" || strings.Contains(strings.ToLower(d.ID), "hm_") {
						detOS, detMod := device.DetectDeviceOSAndModelWithID(d.ID, d.UA, d.ClientType)
						if osType == "" || osType == "未知系统" || strings.HasPrefix(detOS, "鸿蒙") {
							osType = detOS
						}
						if model == "" {
							model = detMod
						}
					}
					lanIP := d.LanIP
					if lanIP == "" && device.IsPrivateIP(d.IP) {
						lanIP = d.IP
					}
					pubIP := d.PublicIP
					if pubIP == "" && d.IP != "" && !device.IsPrivateIP(d.IP) {
						pubIP = d.IP
					}
					myDevices = append(myDevices, map[string]any{
						"id":           device.OpaqueDeviceRef(d.ID),
						"maskedId":     device.MaskDeviceID(d.ID),
						"platform":     d.Platform,
						"platformName": a.platformDisplayName(d.Platform),
						"clientType":   d.ClientType,
						"osType":       osType,
						"model":        model,
						"lanIp":        lanIP,
						"note":         d.Note,
						"authorizedAt": d.AuthorizedAt,
						"lastSeen":     d.LastSeen,
						"reqCount":     d.ReqCount,
					})
					continue
				}
				// 2. 当前同网络下最近窗口内触发、未被任何人绑定、且用户已开通对应平台名额的待授权设备
				if d.Status != "pending" || d.OwnerUserID != "" {
					continue
				}
				if now-d.LastSeen > winMs {
					continue
				}
				if !device.MatchPendingNetwork(d.IP, clientIP, matchMode) {
					continue
				}
				// 过滤未触发过取流的弱指纹噪音（如首页浏览/静态配置）
				if strings.HasPrefix(d.ID, "weak:") && d.LastPlaySeen == 0 {
					continue
				}
				qk := store.QuotaKey(d.Platform, d.ClientType)
				limit := u.Quotas[qk]
				if limit == 0 || db.IsRouteDisabled(d.Platform, d.ClientType) {
					continue
				}
				if d.LastPlaySeen > 0 && now-d.LastPlaySeen <= winMs {
					hasPlayForKey[qk] = true
				}
				pendCands = append(pendCands, pendCand{d: d, qkey: qk})
			}
			pendingDevices := make([]map[string]any, 0, len(pendCands))
			for _, c := range pendCands {
				// 同一平台+端别下若已有真实取流设备，自动隐藏旁路配置/首页接口产生的其他设备 ID 干扰项
				if hasPlayForKey[c.qkey] && (c.d.LastPlaySeen == 0 || now-c.d.LastPlaySeen > winMs) {
					continue
				}
				osType, model := c.d.OSType, c.d.Model
				if osType == "" || osType == "未知系统" || model == "" || strings.Contains(strings.ToLower(c.d.ID), "hm_") {
					detOS, detMod := device.DetectDeviceOSAndModelWithID(c.d.ID, c.d.UA, c.d.ClientType)
					if osType == "" || osType == "未知系统" || strings.HasPrefix(detOS, "鸿蒙") {
						osType = detOS
					}
					if model == "" {
						model = detMod
					}
				}
				if db.IsOSDisabled(device.NormalizeOSCategory(osType, c.d.ClientType)) {
					continue
				}
				lanIP := c.d.LanIP
				if lanIP == "" && device.IsPrivateIP(c.d.IP) {
					lanIP = c.d.IP
				}
				pubIP := c.d.PublicIP
				if pubIP == "" && c.d.IP != "" && !device.IsPrivateIP(c.d.IP) {
					pubIP = c.d.IP
				}
				pendingDevices = append(pendingDevices, map[string]any{
					"id":           device.OpaqueDeviceRef(c.d.ID),
					"maskedId":     device.MaskDeviceID(c.d.ID),
					"platform":     c.d.Platform,
					"platformName": a.platformDisplayName(c.d.Platform),
					"clientType":   c.d.ClientType,
					"osType":       osType,
					"model":        model,
					"lanIp":        lanIP,
					"lastSeen":     c.d.LastSeen,
					"lastPlaySeen": c.d.LastPlaySeen,
				})
			}
			sort.Slice(pendingDevices, func(i, j int) bool {
				return pendingDevices[i]["lastSeen"].(int64) > pendingDevices[j]["lastSeen"].(int64)
			})
			sort.Slice(myDevices, func(i, j int) bool {
				return myDevices[i]["lastSeen"].(int64) > myDevices[j]["lastSeen"].(int64)
			})

			resp = map[string]any{
				"ok": true,
				"user": map[string]any{
					"id":        u.ID,
					"username":  u.Username,
					"expiresAt": u.ExpiresAt,
					"note":      u.Note,
				},
				"matchMode":      matchMode,
				"windowMin":      winMin,
				"quotaSummary":   quotaSummary,
				"myDevices":      myDevices,
				"pendingDevices": pendingDevices,
			}
		})
		if resp == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "用户不存在"})
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case p == "/relay-api/user/device/bind" && r.Method == http.MethodPost:
		var req struct {
			ID   string `json:"id"`
			Note string `json:"note"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		req.Note = truncateRunes(strings.TrimSpace(req.Note), 40)
		if req.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少设备ID"})
			return
		}
		var errCode int
		var errMsg string
		a.Store.Write(func(db *store.DB) {
			u := store.FindUserByID(db, uid)
			if u == nil || !u.Enabled || (u.ExpiresAt > 0 && now > u.ExpiresAt) {
				errCode = http.StatusForbidden
				errMsg = "当前账号不可用或已过期"
				return
			}
			var target *store.Device
			for _, d := range db.Devices {
				if d != nil && (d.ID == req.ID || device.OpaqueDeviceRef(d.ID) == req.ID) {
					target = d
					break
				}
			}
			if target == nil || target.Status != "pending" || target.OwnerUserID != "" {
				errCode = http.StatusForbidden
				errMsg = "设备不存在、已被绑定或已被拉黑"
				return
			}
			if db.IsRouteDisabled(target.Platform, target.ClientType) {
				errCode = http.StatusForbidden
				errMsg = "该平台端别已被管理员暂停开放"
				return
			}
			matchMode := db.PendingMatchMode
			if matchMode == "" {
				matchMode = "exact_ip"
			}
			winMin := db.PendingWindowMin
			if winMin <= 0 {
				winMin = 15
			}
			// 服务端二次校验同网络与时间窗口，彻底杜绝跨网络 IDOR 抢绑他人设备
			if now-target.LastSeen > int64(winMin)*60*1000 || !device.MatchPendingNetwork(target.IP, clientIP, matchMode) {
				errCode = http.StatusForbidden
				errMsg = "仅允许绑定当前相同网络下近期活跃的待授权设备，请确认设备与手机在同一 Wi-Fi 或热点后重试"
				return
			}
			qk := store.QuotaKey(target.Platform, target.ClientType)
			limit := u.Quotas[qk]
			if limit == 0 {
				errCode = http.StatusForbidden
				errMsg = "管理员未为您开通该平台/端别的授权名额"
				return
			}
			if limit > 0 {
				used := store.CountUserBoundDevices(db, u.ID, target.Platform, target.ClientType)
				if used >= limit {
					errCode = http.StatusForbidden
					errMsg = "该平台名额已满，请先解绑旧设备后再绑定新设备"
					return
				}
			}
			// limit == -1 为无限名额，直接放行
			target.OwnerUserID = u.ID
			target.Status = "ok"
			target.AuthorizedAt = now
			if req.Note != "" {
				target.Note = req.Note
			}
		})
		if errCode != 0 {
			writeJSON(w, errCode, map[string]any{"ok": false, "error": errMsg})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/user/device/unbind" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		var found bool
		a.Store.Write(func(db *store.DB) {
			for _, d := range db.Devices {
				if d != nil && (d.ID == req.ID || device.OpaqueDeviceRef(d.ID) == req.ID) && d.OwnerUserID == uid {
					d.OwnerUserID = ""
					d.Status = "pending"
					d.AuthorizedAt = 0
					d.Note = ""
					found = true
					break
				}
			}
		})
		if !found {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "设备不存在或无权解绑他人设备"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/user/device/note" && r.Method == http.MethodPost:
		var req struct {
			ID   string `json:"id"`
			Note string `json:"note"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		req.Note = truncateRunes(strings.TrimSpace(req.Note), 40)
		var found bool
		a.Store.Write(func(db *store.DB) {
			for _, d := range db.Devices {
				if d != nil && (d.ID == req.ID || device.OpaqueDeviceRef(d.ID) == req.ID) && d.OwnerUserID == uid {
					d.Note = req.Note
					found = true
					break
				}
			}
		})
		if !found {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "设备不存在或无权修改他人设备"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/user/password" && r.Method == http.MethodPost:
		var req struct {
			OldPassword string `json:"oldPassword"`
			NewPassword string `json:"newPassword"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		if len(req.NewPassword) < 6 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "新密码长度不能少于 6 位"})
			return
		}
		var okPass bool
		a.Store.Write(func(db *store.DB) {
			u := store.FindUserByID(db, uid)
			if u == nil {
				return
			}
			if subtle.ConstantTimeCompare([]byte(store.HashUserPass(u.Username, req.OldPassword)), []byte(u.PassHash)) != 1 {
				return
			}
			u.PassHash = store.HashUserPass(u.Username, req.NewPassword)
			u.UpdatedAt = now
			okPass = true
		})
		if !okPass {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "原密码错误"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
	}
}

func (a *AdminHandler) handleAuthDevice(w http.ResponseWriter, r *http.Request) {
	ip := device.ClientIP(r)
	if a.isLocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，请稍后再试"})
		return
	}
	var req struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	_ = json.Unmarshal(raw, &req)
	var matched bool
	a.Store.Write(func(db *store.DB) {
		if db.AuthCode == "" || subtle.ConstantTimeCompare([]byte(req.Code), []byte(db.AuthCode)) != 1 {
			return
		}
		for _, d := range db.Devices {
			if d.ID == req.ID && d.Status != "blocked" {
				d.Status = "ok"
				matched = true
				break
			}
		}
	})
	if !matched {
		a.noteFail(ip)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "授权码或设备ID无效"})
		return
	}
	a.clearFail(ip)
	_ = a.Store.Save()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AdminHandler) handleAPI(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/relay-api/state" && r.Method == http.MethodGet:
		var resp map[string]any
		a.Store.Read(func(db *store.DB) {
			plats := make([]map[string]any, 0)
			for _, ad := range a.Registry.List() {
				routes := map[string]string{
					"app": "/_p/" + ad.ID() + "/app/<sub>",
					"tv":  "/_p/" + ad.ID() + "/tv/<sub>",
				}
				plats = append(plats, map[string]any{
					"id":        ad.ID(),
					"name":      ad.Name(),
					"relayPort": 8601,
					"routes":    routes,
					"ports":     ad.DefaultPorts(),
					"upstreams": ad.Upstreams(),
				})
			}
			accs := make([]map[string]any, 0, len(db.Accounts))
			for _, acc := range db.Accounts {
				accs = append(accs, map[string]any{
					"id":          acc.ID,
					"platform":    acc.Platform,
					"clientScope": acc.ClientScope,
					"name":        acc.Name,
					"uid":         acc.UID,
					"vip":         acc.VIP,
					"vipLabel":    acc.VIPLabel,
					"expiresAt":   acc.ExpiresAt,
					"valid":       acc.Valid,
					"disabled":    acc.Disabled,
					"failCount":   acc.FailCount,
					"lastCheck":   acc.LastCheck,
					"lastRefresh": acc.LastRefresh,
					"hasCookie":   acc.Cookie != "",
					"tokenKeys":   len(acc.Tokens),
				})
			}
			userNameByID := make(map[string]string, len(db.Users))
			usersOut := make([]map[string]any, 0, len(db.Users))
			for _, u := range db.Users {
				if u == nil {
					continue
				}
				userNameByID[u.ID] = u.Username
				usedMap := make(map[string]int)
				totalBound := 0
				for _, d := range db.Devices {
					if d != nil && d.Status == "ok" && d.OwnerUserID == u.ID {
						qk := store.QuotaKey(d.Platform, d.ClientType)
						usedMap[qk]++
						totalBound++
					}
				}
				quotasCopy := make(map[string]int, len(u.Quotas))
				for k, v := range u.Quotas {
					quotasCopy[k] = v
				}
				usersOut = append(usersOut, map[string]any{
					"id":         u.ID,
					"username":   u.Username,
					"enabled":    u.Enabled,
					"expiresAt":  u.ExpiresAt,
					"note":       u.Note,
					"quotas":     quotasCopy,
					"usedQuotas": usedMap,
					"totalBound": totalBound,
					"createdAt":  u.CreatedAt,
					"updatedAt":  u.UpdatedAt,
				})
			}
			var harmonyDevs, weakDevs int
			devsOut := make([]map[string]any, 0, len(db.Devices))
			for _, d := range db.Devices {
				if d == nil {
					continue
				}
				osType, model := d.OSType, d.Model
				if osType == "" || osType == "未知系统" || model == "" || strings.Contains(strings.ToLower(d.ID), "hm_") {
					detOS, detMod := device.DetectDeviceOSAndModelWithID(d.ID, d.UA, d.ClientType)
					if osType == "" || osType == "未知系统" || strings.HasPrefix(detOS, "鸿蒙") {
						osType = detOS
					}
					if model == "" {
						model = detMod
					}
				}
				lowID := strings.ToLower(d.ID)
				devKind := "native"
				switch {
				case strings.HasPrefix(lowID, "weak:"):
					devKind = "weak"
					weakDevs++
				case strings.Contains(lowID, "hm_") || strings.Contains(osType, "鸿蒙"):
					devKind = "harmony_hw"
				case strings.HasPrefix(lowID, "x-relay-device:") || strings.Contains(lowID, "|x-relay-device:"):
					devKind = "client_hw"
				}
				if strings.Contains(osType, "鸿蒙") || strings.Contains(lowID, "hm_") {
					harmonyDevs++
				}
				lanIP := d.LanIP
				if lanIP == "" && device.IsPrivateIP(d.IP) {
					lanIP = d.IP
				}
				pubIP := d.PublicIP
				if pubIP == "" && d.IP != "" && !device.IsPrivateIP(d.IP) {
					pubIP = d.IP
				}
				devsOut = append(devsOut, map[string]any{
					"id":            d.ID,
					"devKind":       devKind,
					"name":          d.Name,
					"ua":            d.UA,
					"osType":        osType,
					"model":         model,
					"ip":            d.IP,
					"publicIp":      pubIP,
					"lanIp":         lanIP,
					"platform":      d.Platform,
					"clientType":    d.ClientType,
					"status":        d.Status,
					"ownerUserId":   d.OwnerUserID,
					"ownerUsername": userNameByID[d.OwnerUserID],
					"authorizedAt":  d.AuthorizedAt,
					"reqCount":      d.ReqCount,
					"blocked":       d.Blocked,
					"firstSeen":     d.FirstSeen,
					"lastSeen":      d.LastSeen,
					"lastPlaySeen":  d.LastPlaySeen,
					"note":          d.Note,
				})
			}
			sort.Slice(devsOut, func(i, j int) bool {
				return devsOut[i]["lastSeen"].(int64) > devsOut[j]["lastSeen"].(int64)
			})
			disabledRoutesOut := make(map[string]bool, len(db.DisabledRoutes))
			for k, v := range db.DisabledRoutes {
				if v {
					disabledRoutesOut[k] = true
				}
			}
			disabledOSOut := make(map[string]bool, len(db.DisabledOS))
			for k, v := range db.DisabledOS {
				if v {
					disabledOSOut[k] = true
				}
			}
			resp = map[string]any{
				"ok":                true,
				"shareMode":         db.ShareMode,
				"qualityMode":       db.QualityMode,
				"gateBrowse":        db.GateBrowse,
				"autoApprove":       db.AutoApprove,
				"requireApiKey":     db.RequireAPIKey,
				"enforceDeviceAuth": db.EnforceDeviceAuth,
				"pendingMatchMode":  db.PendingMatchMode,
				"pendingWindowMin":  db.PendingWindowMin,
				"authCode":          db.AuthCode,
				"relayApiKey":       db.RelayAPIKey,
				"cacheOn":           db.CacheOn,
				"deviceIdPolicy":    "strong_only",
				"harmonyDevices":    harmonyDevs,
				"weakDevices":       weakDevs,
				"disabledRoutes":    disabledRoutesOut,
				"disabledOs":        disabledOSOut,
				"platforms":         plats,
				"accounts":          accs,
				"users":             usersOut,
				"devices":           devsOut,
				"metrics":           a.Metrics.Snapshot(),
				"cache":             a.Cache.Stats(),
			}
		})
		writeJSON(w, http.StatusOK, resp)

	case p == "/relay-api/settings" && r.Method == http.MethodPost:
		var req struct {
			ShareMode         *string `json:"shareMode"`
			QualityMode       *string `json:"qualityMode"`
			GateBrowse        *bool   `json:"gateBrowse"`
			AutoApprove       *bool   `json:"autoApprove"`
			RequireAPIKey     *bool   `json:"requireApiKey"`
			EnforceDeviceAuth *bool   `json:"enforceDeviceAuth"`
			PendingMatchMode  *string `json:"pendingMatchMode"`
			PendingWindowMin  *int    `json:"pendingWindowMin"`
			AuthCode          *string `json:"authCode"`
			CacheOn           *bool   `json:"cacheOn"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		_ = json.Unmarshal(raw, &req)
		a.Store.Write(func(db *store.DB) {
			if req.ShareMode != nil && (*req.ShareMode == "stealth" || *req.ShareMode == "full" || *req.ShareMode == "off") {
				db.ShareMode = *req.ShareMode
			}
			if req.QualityMode != nil && (*req.QualityMode == "4k" || *req.QualityMode == "1080" || *req.QualityMode == "auto") {
				db.QualityMode = *req.QualityMode
			}
			if req.GateBrowse != nil {
				db.GateBrowse = *req.GateBrowse
			}
			if req.AutoApprove != nil {
				db.AutoApprove = *req.AutoApprove
			}
			if req.RequireAPIKey != nil {
				db.RequireAPIKey = *req.RequireAPIKey
			}
			if req.EnforceDeviceAuth != nil {
				db.EnforceDeviceAuth = *req.EnforceDeviceAuth
			}
			if req.PendingMatchMode != nil && (*req.PendingMatchMode == "exact_ip" || *req.PendingMatchMode == "lan_subnet") {
				db.PendingMatchMode = *req.PendingMatchMode
			}
			if req.PendingWindowMin != nil && *req.PendingWindowMin >= 1 && *req.PendingWindowMin <= 1440 {
				db.PendingWindowMin = *req.PendingWindowMin
			}
			if req.AuthCode != nil {
				db.AuthCode = *req.AuthCode
			}
			if req.CacheOn != nil {
				db.CacheOn = *req.CacheOn
			}
		})
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/admin/user/upsert" && r.Method == http.MethodPost:
		var req struct {
			ID        string         `json:"id"`
			Username  string         `json:"username"`
			Password  string         `json:"password"`
			Enabled   *bool          `json:"enabled"`
			ExpiresAt int64          `json:"expiresAt"`
			Note      string         `json:"note"`
			Quotas    map[string]int `json:"quotas"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 32768))
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON 格式错误"})
			return
		}
		req.ID = strings.TrimSpace(req.ID)
		req.Username = strings.TrimSpace(req.Username)
		req.Note = truncateRunes(strings.TrimSpace(req.Note), 80)

		cleanQuotas := make(map[string]int)
		for k, v := range req.Quotas {
			plat, ct, ok := strings.Cut(strings.ToLower(strings.TrimSpace(k)), ":")
			if !ok || plat == "" || (ct != "tv" && ct != "app") {
				continue
			}
			if v < -1 {
				v = -1
			}
			if v != 0 {
				cleanQuotas[plat+":"+ct] = v
			}
		}

		now := time.Now().UnixMilli()
		var errCode int
		var errMsg, savedID string
		var revokedUID string
		a.Store.Write(func(db *store.DB) {
			if req.ID != "" {
				u := store.FindUserByID(db, req.ID)
				if u == nil {
					errCode = http.StatusNotFound
					errMsg = "用户不存在"
					return
				}
				if req.Username != "" && !strings.EqualFold(req.Username, u.Username) {
					if dup := store.FindUserByUsername(db, req.Username); dup != nil && dup.ID != u.ID {
						errCode = http.StatusConflict
						errMsg = "用户名已存在"
						return
					}
					if req.Password == "" {
						errCode = http.StatusBadRequest
						errMsg = "修改用户名时必须同时重新设置密码"
						return
					}
					u.Username = req.Username
				}
				if req.Password != "" {
					if len(req.Password) < 6 {
						errCode = http.StatusBadRequest
						errMsg = "密码长度不能少于 6 位"
						return
					}
					u.PassHash = store.HashUserPass(u.Username, req.Password)
				}
				if req.Enabled != nil {
					u.Enabled = *req.Enabled
					if !u.Enabled {
						revokedUID = u.ID
					}
				}
				u.ExpiresAt = req.ExpiresAt
				u.Note = req.Note
				u.Quotas = cleanQuotas
				u.UpdatedAt = now
				store.ReconcileUserQuotaDevices(db, u)
				savedID = u.ID
				return
			}

			// 新建用户
			if len(req.Username) < 2 || len(req.Username) > 32 {
				errCode = http.StatusBadRequest
				errMsg = "用户名长度需在 2-32 个字符之间"
				return
			}
			if len(req.Password) < 6 {
				errCode = http.StatusBadRequest
				errMsg = "初始密码长度不能少于 6 位"
				return
			}
			if store.FindUserByUsername(db, req.Username) != nil {
				errCode = http.StatusConflict
				errMsg = "用户名已存在"
				return
			}
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			u := &store.User{
				ID:        store.NewUserID(),
				Username:  req.Username,
				PassHash:  store.HashUserPass(req.Username, req.Password),
				Enabled:   enabled,
				ExpiresAt: req.ExpiresAt,
				Note:      req.Note,
				Quotas:    cleanQuotas,
				CreatedAt: now,
				UpdatedAt: now,
			}
			db.Users = append(db.Users, u)
			savedID = u.ID
		})
		if errCode != 0 {
			writeJSON(w, errCode, map[string]any{"ok": false, "error": errMsg})
			return
		}
		if revokedUID != "" {
			a.revokeUserSessions(revokedUID)
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": savedID})

	case p == "/relay-api/admin/user/delete" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		var deleted bool
		a.Store.Write(func(db *store.DB) {
			next := make([]*store.User, 0, len(db.Users))
			for _, u := range db.Users {
				if u != nil && u.ID == req.ID {
					deleted = true
					continue
				}
				next = append(next, u)
			}
			if !deleted {
				return
			}
			db.Users = next
			// 同步回收该用户名下所有已绑定设备，防止孤儿设备继续放行 VIP
			for _, d := range db.Devices {
				if d != nil && d.OwnerUserID == req.ID {
					d.OwnerUserID = ""
					d.Status = "pending"
					d.AuthorizedAt = 0
				}
			}
		})
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "用户不存在"})
			return
		}
		a.revokeUserSessions(req.ID)
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/admin/user/batch" && r.Method == http.MethodPost:
		var req struct {
			IDs    []string `json:"ids"`
			Action string   `json:"action"` // enable, disable, delete
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 128*1024))
		if err := json.Unmarshal(raw, &req); err != nil || len(req.IDs) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请至少选择一个用户"})
			return
		}
		idSet := make(map[string]bool, len(req.IDs))
		for _, id := range req.IDs {
			if s := strings.TrimSpace(id); s != "" {
				idSet[s] = true
			}
		}
		now := time.Now().UnixMilli()
		affected := 0
		var revokedIDs []string
		var errMsg string
		a.Store.Write(func(db *store.DB) {
			switch req.Action {
			case "enable", "disable":
				wantEnabled := req.Action == "enable"
				for _, u := range db.Users {
					if u == nil || !idSet[u.ID] {
						continue
					}
					u.Enabled = wantEnabled
					u.UpdatedAt = now
					if !wantEnabled {
						revokedIDs = append(revokedIDs, u.ID)
					}
					affected++
				}
			case "delete":
				next := make([]*store.User, 0, len(db.Users))
				for _, u := range db.Users {
					if u != nil && idSet[u.ID] {
						revokedIDs = append(revokedIDs, u.ID)
						affected++
						continue
					}
					next = append(next, u)
				}
				db.Users = next
				for _, d := range db.Devices {
					if d != nil && idSet[d.OwnerUserID] {
						d.OwnerUserID = ""
						d.Status = "pending"
						d.AuthorizedAt = 0
					}
				}
			default:
				errMsg = "不支持的批量用户操作"
			}
		})
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errMsg})
			return
		}
		for _, ruid := range revokedIDs {
			a.revokeUserSessions(ruid)
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "affected": affected})

	case p == "/relay-api/access/update" && r.Method == http.MethodPost:
		var req struct {
			DisabledRoutes map[string]bool `json:"disabledRoutes"`
			DisabledOS     map[string]bool `json:"disabledOs"`
			SetRoutes      map[string]bool `json:"setRoutes"`
			SetOS          map[string]bool `json:"setOs"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON 格式错误"})
			return
		}
		validOS := map[string]bool{
			"android": true, "android_tv": true, "harmony": true, "harmony_tv": true, "ios": true, "pc": true,
		}
		a.Store.Write(func(db *store.DB) {
			if db.DisabledRoutes == nil {
				db.DisabledRoutes = map[string]bool{}
			}
			if db.DisabledOS == nil {
				db.DisabledOS = map[string]bool{}
			}
			if req.DisabledRoutes != nil {
				next := make(map[string]bool)
				for k, v := range req.DisabledRoutes {
					if !v {
						continue
					}
					plat, ct, ok := strings.Cut(strings.ToLower(strings.TrimSpace(k)), ":")
					if ok && plat != "" && (ct == "app" || ct == "tv") {
						next[plat+":"+ct] = true
					}
				}
				db.DisabledRoutes = next
			}
			for k, v := range req.SetRoutes {
				plat, ct, ok := strings.Cut(strings.ToLower(strings.TrimSpace(k)), ":")
				if !ok || plat == "" || (ct != "app" && ct != "tv") {
					continue
				}
				if v {
					db.DisabledRoutes[plat+":"+ct] = true
				} else {
					delete(db.DisabledRoutes, plat+":"+ct)
				}
			}
			if req.DisabledOS != nil {
				next := make(map[string]bool)
				for k, v := range req.DisabledOS {
					lk := strings.ToLower(strings.TrimSpace(k))
					if v && validOS[lk] {
						next[lk] = true
					}
				}
				db.DisabledOS = next
			}
			for k, v := range req.SetOS {
				lk := strings.ToLower(strings.TrimSpace(k))
				if !validOS[lk] {
					continue
				}
				if v {
					db.DisabledOS[lk] = true
				} else {
					delete(db.DisabledOS, lk)
				}
			}
		})
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/account/import" && r.Method == http.MethodPost:
		var req struct {
			Platform      string            `json:"platform"`
			ClientScope   string            `json:"clientScope"`
			Name          string            `json:"name"`
			UID           string            `json:"uid"`
			Cookie        string            `json:"cookie"`
			Tokens        map[string]string `json:"tokens"`
			DeviceProfile map[string]string `json:"deviceProfile"`
			VIP           bool              `json:"vip"`
			VIPLabel      string            `json:"vipLabel"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if a.Registry.Get(req.Platform) == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid platform"})
			return
		}
		acc := a.Store.UpsertAccount(&store.Account{
			Platform:      req.Platform,
			ClientScope:   req.ClientScope,
			Name:          req.Name,
			UID:           req.UID,
			Cookie:        req.Cookie,
			Tokens:        req.Tokens,
			DeviceProfile: req.DeviceProfile,
			VIP:           req.VIP,
			VIPLabel:      req.VIPLabel,
			Valid:         true,
			FailCount:     0,
			LastRefresh:   time.Now().UnixMilli(),
		})
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": acc.ID})

	case p == "/relay-api/account/note" && r.Method == http.MethodPost:
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.Name = truncateRunes(strings.TrimSpace(req.Name), 40)
		var found bool
		a.Store.Write(func(db *store.DB) {
			for _, acc := range db.Accounts {
				if acc != nil && acc.ID == req.ID {
					acc.Name = req.Name
					acc.UpdatedAt = time.Now().UnixMilli()
					found = true
					break
				}
			}
		})
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account not found"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/account/delete" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		if req.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing account id"})
			return
		}
		var deleted bool
		a.Store.Write(func(db *store.DB) {
			next := make([]*store.Account, 0, len(db.Accounts))
			for _, acc := range db.Accounts {
				if acc != nil && acc.ID == req.ID {
					deleted = true
					continue
				}
				next = append(next, acc)
			}
			if !deleted {
				return
			}
			db.Accounts = next
			for _, d := range db.Devices {
				if d != nil && d.AccID == req.ID {
					d.AccID = ""
				}
			}
		})
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account not found"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/account/toggle" && r.Method == http.MethodPost:
		var req struct {
			ID       string `json:"id"`
			Disabled bool   `json:"disabled"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		var found bool
		a.Store.Write(func(db *store.DB) {
			for _, acc := range db.Accounts {
				if acc != nil && acc.ID == req.ID {
					acc.Disabled = req.Disabled
					acc.UpdatedAt = time.Now().UnixMilli()
					found = true
					break
				}
			}
		})
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account not found"})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/account/batch" && r.Method == http.MethodPost:
		var req struct {
			IDs    []string `json:"ids"`
			Action string   `json:"action"` // enable, disable, delete
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 128*1024))
		if err := json.Unmarshal(raw, &req); err != nil || len(req.IDs) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请至少选择一个 VIP 账号"})
			return
		}
		idSet := make(map[string]bool, len(req.IDs))
		for _, id := range req.IDs {
			if s := strings.TrimSpace(id); s != "" {
				idSet[s] = true
			}
		}
		now := time.Now().UnixMilli()
		affected := 0
		var errMsg string
		a.Store.Write(func(db *store.DB) {
			switch req.Action {
			case "enable", "disable":
				wantDisabled := req.Action == "disable"
				for _, acc := range db.Accounts {
					if acc == nil || !idSet[acc.ID] {
						continue
					}
					acc.Disabled = wantDisabled
					acc.UpdatedAt = now
					affected++
				}
			case "delete":
				next := make([]*store.Account, 0, len(db.Accounts))
				for _, acc := range db.Accounts {
					if acc != nil && idSet[acc.ID] {
						affected++
						continue
					}
					next = append(next, acc)
				}
				db.Accounts = next
				for _, d := range db.Devices {
					if d != nil && idSet[d.AccID] {
						d.AccID = ""
					}
				}
			default:
				errMsg = "不支持的批量账号操作"
			}
		})
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errMsg})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "affected": affected})

	case p == "/relay-api/account/refresh" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		var targetAcc *store.Account
		a.Store.Read(func(db *store.DB) {
			for _, acc := range db.Accounts {
				if acc.ID == req.ID {
					targetAcc = store.CloneAccount(acc)
					break
				}
			}
		})
		if targetAcc == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account not found"})
			return
		}
		ad := a.Registry.Get(targetAcc.Platform)
		if ad == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown platform"})
			return
		}
		dbSnap := a.Store.SnapshotConfig()
		client, _ := a.Egress.ClientFor(&dbSnap, "default")
		ok, msg := ad.RefreshAccount(context.Background(), client, targetAcc)
		if ok {
			targetAcc.Valid = true
			targetAcc.FailCount = 0
			a.Store.UpsertAccount(targetAcc)
			_ = a.Store.Save()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "message": msg})

	case p == "/relay-api/device/status" && r.Method == http.MethodPost:
		var req struct {
			ID          string  `json:"id"`
			Status      string  `json:"status"`
			Unbind      bool    `json:"unbind"`
			OwnerUserID *string `json:"ownerUserId"`
			Note        *string `json:"note"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		req.ID = strings.TrimSpace(req.ID)
		if req.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing device id"})
			return
		}
		if req.Status != "" && req.Status != "ok" && req.Status != "pending" && req.Status != "blocked" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid status"})
			return
		}
		now := time.Now().UnixMilli()
		var errCode int
		var errMsg string
		a.Store.Write(func(db *store.DB) {
			var target *store.Device
			for _, d := range db.Devices {
				if d != nil && d.ID == req.ID {
					target = d
					break
				}
			}
			if target == nil {
				errCode = http.StatusNotFound
				errMsg = "设备不存在"
				return
			}
			if req.OwnerUserID != nil && !req.Unbind {
				oid := strings.TrimSpace(*req.OwnerUserID)
				if oid != "" && store.FindUserByID(db, oid) == nil {
					errCode = http.StatusBadRequest
					errMsg = "目标归属用户不存在"
					return
				}
				target.OwnerUserID = oid
			}
			if req.Status != "" {
				target.Status = req.Status
			}
			if req.Unbind {
				target.OwnerUserID = ""
				target.AuthorizedAt = 0
				if req.Status == "" {
					target.Status = "pending"
				}
			}
			// 状态一致性约束：非 ok 状态（pending / blocked）一律不得残留归属用户，杜绝既不在已绑定也不在待授权的幽灵设备
			if target.Status != "ok" {
				target.OwnerUserID = ""
				target.AuthorizedAt = 0
			} else if target.AuthorizedAt == 0 {
				target.AuthorizedAt = now
			}
			if req.Note != nil {
				target.Note = truncateRunes(strings.TrimSpace(*req.Note), 40)
			}
		})
		if errCode != 0 {
			writeJSON(w, errCode, map[string]any{"ok": false, "error": errMsg})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/device/batch" && r.Method == http.MethodPost:
		var req struct {
			IDs         []string `json:"ids"`
			Action      string   `json:"action"` // ok, pending, unbind, blocked, assign, delete
			OwnerUserID string   `json:"ownerUserId"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if err := json.Unmarshal(raw, &req); err != nil || len(req.IDs) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请至少选择一台设备"})
			return
		}
		idSet := make(map[string]bool, len(req.IDs))
		for _, id := range req.IDs {
			if s := strings.TrimSpace(id); s != "" {
				idSet[s] = true
			}
		}
		now := time.Now().UnixMilli()
		affected := 0
		var errMsg string
		a.Store.Write(func(db *store.DB) {
			switch req.Action {
			case "delete":
				next := make([]*store.Device, 0, len(db.Devices))
				for _, d := range db.Devices {
					if d != nil && idSet[d.ID] {
						affected++
						continue
					}
					next = append(next, d)
				}
				db.Devices = next
			case "ok", "pending", "unbind", "blocked", "assign":
				if req.Action == "assign" && req.OwnerUserID != "" && store.FindUserByID(db, req.OwnerUserID) == nil {
					errMsg = "目标用户不存在"
					return
				}
				for _, d := range db.Devices {
					if d == nil || !idSet[d.ID] {
						continue
					}
					switch req.Action {
					case "ok":
						d.Status = "ok"
						if d.AuthorizedAt == 0 {
							d.AuthorizedAt = now
						}
					case "pending", "unbind":
						d.Status = "pending"
						d.OwnerUserID = ""
						d.AuthorizedAt = 0
					case "blocked":
						d.Status = "blocked"
						d.OwnerUserID = ""
						d.AuthorizedAt = 0
					case "assign":
						d.OwnerUserID = strings.TrimSpace(req.OwnerUserID)
						d.Status = "ok"
						d.AuthorizedAt = now
					}
					affected++
				}
			default:
				errMsg = "不支持的批量操作类型"
			}
		})
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errMsg})
			return
		}
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "affected": affected})

	case p == "/relay-api/device/delete" && r.Method == http.MethodPost:
		var req struct {
			ID string `json:"id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		_ = json.Unmarshal(raw, &req)
		a.Store.Write(func(db *store.DB) {
			next := make([]*store.Device, 0, len(db.Devices))
			for _, d := range db.Devices {
				if d != nil && d.ID == req.ID {
					continue
				}
				next = append(next, d)
			}
			db.Devices = next
		})
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case p == "/relay-api/device/purge-weak" && r.Method == http.MethodPost:
		var removed int
		a.Store.Write(func(db *store.DB) {
			removed = store.PurgeWeakDevices(db)
		})
		_ = a.Store.Save()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
	}
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}
