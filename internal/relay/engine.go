package relay

import (
	"bytes"
	"compress/gzip"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"media-relay-go/internal/cache"
	"media-relay-go/internal/device"
	"media-relay-go/internal/metrics"
	"media-relay-go/internal/proxy"
	"media-relay-go/internal/store"
)

type Engine struct {
	Store     *store.Store
	Registry  *Registry
	Devices   *device.Manager
	Egress    *proxy.Manager
	Metrics   *metrics.Metrics
	Cache     *cache.Cache
	AdminH    http.Handler
	AdminPort int
	RelayPort int
}

func NewEngine(st *store.Store, rg *Registry, dm *device.Manager, pm *proxy.Manager, mt *metrics.Metrics, cc *cache.Cache) *Engine {
	return &Engine{
		Store:    st,
		Registry: rg,
		Devices:  dm,
		Egress:   pm,
		Metrics:  mt,
		Cache:    cc,
	}
}

func isAdminRoute(p string) bool {
	return strings.HasPrefix(p, "/panel") ||
		strings.HasPrefix(p, "/user") ||
		strings.HasPrefix(p, "/auth") ||
		strings.HasPrefix(p, "/status") ||
		strings.HasPrefix(p, "/assets/") ||
		strings.HasPrefix(p, "/relay-api/")
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	localPort := ParseLocalPort(r)
	// 单端口模式（AdminPort == RelayPort）：管理路由与业务路由走同一个端口，不再互相禁止
	singlePort := e.AdminPort > 0 && e.AdminPort == e.RelayPort
	if r.URL.Path == "/" && e.AdminH != nil && e.AdminPort > 0
		&& (localPort == e.AdminPort || singlePort) {
		e.AdminH.ServeHTTP(w, r)
		return
	}
	if isAdminRoute(r.URL.Path) {
		// 管理/授权/状态路由严格隔离：若配置了专属 AdminPort，业务代理端口禁止越权访问管理路由
		if e.AdminH != nil && (e.AdminPort == 0 || localPort == 0 || localPort == e.AdminPort || singlePort) {
			e.AdminH.ServeHTTP(w, r)
			return
		}
		http.Error(w, `{"code":-403,"message":"admin route forbidden on relay port"}`, http.StatusForbidden)
		return
	}
	if e.AdminPort > 0 && localPort == e.AdminPort && !singlePort {
		http.Error(w, `{"code":-403,"message":"relay traffic forbidden on admin port"}`, http.StatusForbidden)
		return
	}

	// 支持将 /_rk/<key>/... 与 /_p/<platform>/<clientType>/<sub>/... 任意顺序作为统一端口路由前缀，剥离后防止透传给上游
	var pathKey string
	var pathRoute PathRoute
	var hasPathRoute bool
	for i := 0; i < 2; i++ {
		if pathKey == "" {
			if k := device.StripPathRelayKey(r); k != "" {
				pathKey = k
				continue
			}
		}
		if !hasPathRoute {
			if pr, ok := StripPathRoute(r); ok {
				pathRoute = pr
				hasPathRoute = true
				continue
			}
		}
		break
	}
	if isAdminRoute(r.URL.Path) {
		http.Error(w, `{"code":-403,"message":"admin route forbidden via relay key prefix"}`, http.StatusForbidden)
		return
	}
	if !hasPathRoute && e.RelayPort > 0 && localPort == e.RelayPort {
		http.Error(w, `{"code":-400,"message":"missing unified route prefix /_p/<platform>/<client>/<sub>"}`, http.StatusBadRequest)
		return
	}

	ad, clientType, sub, target := e.Registry.ResolveWithRoute(r, localPort, pathRoute)
	if ad == nil {
		http.Error(w, `{"code":-404,"message":"unknown platform route"}`, http.StatusNotFound)
		return
	}
	pathRoutePrefix := ""
	if hasPathRoute || (e.RelayPort > 0 && localPort == e.RelayPort) {
		pathRoutePrefix = "/_p/" + ad.ID() + "/" + clientType + "/_"
	}
	ip := device.ClientIP(r)

	// 解包受信任动态目标路径：
	// - /_ckc/<scheme>/<host>/<orig_path>：专用于 DRM License 等回源（强制按取流路径处理）
	// - /__host/<scheme>/<host>/<orig_path>：通用业务子域名回源（仍由 IsPlayurl 决定是否注账号）
	// 二者均严格受 MatchHost 白名单约束，防止 SSRF。
	upScheme := "https"
	isDynCKC := false
	for _, dynPrefix := range []string{"/_ckc/", "/__host/"} {
		if strings.HasPrefix(r.URL.Path, dynPrefix) {
			dynScheme, dynHost, dynPath, ok := parseDynamicTarget(r.URL.Path, dynPrefix)
			hm, hasMatcher := ad.(interface{ MatchHost(string) bool })
			if !ok || !hasMatcher || !hm.MatchHost(dynHost) {
				http.Error(w, `{"code":-400,"message":"invalid dynamic upstream target"}`, http.StatusBadRequest)
				return
			}
			isDynCKC = dynPrefix == "/_ckc/"
			upScheme = dynScheme
			target = dynHost
			sub = resolveSubForDynamicHost(ad, clientType, dynHost, dynPath, r)
			r.URL.Path = dynPath
			if r.URL.RawPath != "" {
				if _, _, rawDynPath, rok := parseDynamicTarget(r.URL.RawPath, dynPrefix); rok {
					r.URL.RawPath = rawDynPath
				} else {
					r.URL.RawPath = ""
				}
			}
			break
		}
	}

	// 预读最多 64KB 请求体用于识别 POST /getvinfo 等表单中的 guid，同时无缝拼接供后续全文读取
	var peekBody []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		peekBody, _ = io.ReadAll(io.LimitReader(r.Body, 64*1024))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peekBody), r.Body))
	}

	dbSnap := e.Store.SnapshotConfig()

	pathStr := r.URL.RequestURI()
	barePath := r.URL.Path
	isRelayIdentity := barePath == "/__relay_identity" || strings.HasSuffix(barePath, "/__relay_identity")
	isPlay := isDynCKC || (!isRelayIdentity && ad.IsPlayurl(r, barePath, clientType))

	keyOK := device.VerifyRelayKeyWithPath(r, dbSnap.RelayAPIKey, pathKey)
	// 仅在真正解析取流 (isPlay) 或受控身份同步请求时才登记新设备入库，彻底杜绝首页推荐/配置/广告/内嵌支付宝 WebView
	// 等非解析接口往设备表写入旁路 ID 或 weak 垃圾；仅在 AutoApprove && !EnforceDeviceAuth && keyOK
	// 场景下允许强设备经 /_rk/<key> 首次自动入白（弱指纹仍不得入库）。
	allowCreateDev := isPlay || isRelayIdentity || (dbSnap.AutoApprove && !dbSnap.EnforceDeviceAuth && keyOK)
	dev, weak := e.Devices.TouchWithOptions(e.Store, r, peekBody, ad.ID(), clientType, keyOK, allowCreateDev)
	if dev != nil {
		device.MaybeLogRequestDebug(r, peekBody, ad.ID(), clientType, isPlay, dev.ID, weak)
	}
	if device.IsBlacklisted(&dbSnap, dev, ip) {
		http.Error(w, `{"code":-403,"message":"blocked"}`, http.StatusForbidden)
		return
	}
	if dbSnap.IsRouteDisabled(ad.ID(), clientType) {
		log.Printf("[ACCESS-BLOCK] reason=route_disabled platform=%s client=%s ip=%s path=%s", ad.ID(), clientType, ip, barePath)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":-403,"message":"platform client disabled"}`))
		return
	}
	if len(dbSnap.DisabledOS) > 0 {
		osType := ""
		devID := ""
		if dev != nil {
			osType = dev.OSType
			devID = dev.ID
		}
		if osType == "" {
			osType, _ = device.DetectDeviceOSAndModelWithID(devID, r.Header.Get("User-Agent"), clientType)
		}
		if osCat := device.NormalizeOSCategory(osType, clientType); dbSnap.IsOSDisabled(osCat) {
			log.Printf("[ACCESS-BLOCK] reason=os_disabled os=%s(%s) platform=%s client=%s ip=%s path=%s", osCat, osType, ad.ID(), clientType, ip, barePath)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":-403,"message":"os disabled"}`))
			return
		}
	}
	// 全接口强制鉴权：未携带有效 RelayAPIKey 时，仅允许强设备指纹 (!weak) 且已完成认证/审批 (dev.Status=="ok") 的设备访问，
	// 严禁弱指纹或未经 Key 授权的新设备借 AutoApprove 绕过 401。
	if dbSnap.RequireAPIKey && !keyOK && (weak || dev == nil || dev.Status != "ok") {
		http.Error(w, `{"code":-401,"message":"unauthorized: valid relay key or authorized device required"}`, http.StatusUnauthorized)
		return
	}
	if !keyOK && device.ShouldGate(&dbSnap, r, dev) {
		http.Error(w, `{"code":-403,"message":"device unauthorized"}`, http.StatusForbidden)
		return
	}

	if dbSnap.RLOn {
		// 对未持合法 RelayAPIKey 且仅靠弱指纹的匿名请求执行严格 anon 限流，防止扫描爆破
		if weak && !keyOK && !e.Devices.Allow("anon|"+ip, dbSnap.RLAnonPerMin, time.Minute) {
			e.Metrics.IncRL("anon")
			http.Error(w, `{"code":-429,"message":"anon rate limit"}`, http.StatusTooManyRequests)
			return
		}
	}

	e.Store.TodayStat(true, false)

	// 阻断设备心跳/埋点/多设备风控上报接口，避免暴露真实多台客户端设备（纯本地 stub，不消耗上游配额）
	if !isRelayIdentity && ad.IsDeviceTelemetry(r, barePath) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Relay-Platform", ad.ID())
		w.Header().Set("X-Relay-Client", clientType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"ret":0,"msg":"ok"}`))
		return
	}
	shareMode := dbSnap.ShareMode
	if shareMode == "" {
		shareMode = "stealth"
	}
	// 短路升级/热更检查请求，防止客户端弹窗提示强制升级
	// 须在 !isPlay 之前由 updateStubResponse 按路径/模块精准判定，并排除 /_ckc/ 动态地址）。
	if !isDynCKC && !isRelayIdentity {
		if stubCT, stubBody, matched := updateStubResponse(ad.ID(), target, r, barePath, peekBody); matched {
			w.Header().Set("Content-Type", stubCT)
			w.Header().Set("X-Relay-Platform", ad.ID())
			w.Header().Set("X-Relay-Client", clientType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(stubBody))
			return
		}
	}
	// 短路纯播前/贴片广告，按平台返回结构化空响应，绝不影响正片播放（纯本地 stub，避免高并发广告上报触发 429）
	if !isPlay && !isRelayIdentity {
		if stubCT, stubBody, matched := adStubResponse(ad.ID(), target, r, barePath); matched {
			w.Header().Set("Content-Type", stubCT)
			w.Header().Set("X-Relay-Platform", ad.ID())
			w.Header().Set("X-Relay-Client", clientType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(stubBody))
			return
		}
	}

	// 真正需回源上游的请求再执行 IP 与设备每分钟限流
	if dbSnap.RLOn {
		if !e.Devices.Allow("ip|"+ip, dbSnap.RLIpPerMin, time.Minute) {
			e.Metrics.IncRL("ip")
			http.Error(w, `{"code":-429,"message":"rate limit"}`, http.StatusTooManyRequests)
			return
		}
		if dev != nil && !weak && !e.Devices.Allow("dev|"+dev.ID, dbSnap.RLDevPerMin, time.Minute) {
			e.Metrics.IncRL("dev")
			http.Error(w, `{"code":-429,"message":"device rate limit"}`, http.StatusTooManyRequests)
			return
		}
	}
	// 严格隔离登录态：stealth 模式下仅对“取流(获取视频播放链接)”及受控默认设备同步接口选用 VIP 账号，
	// 其余所有业务/个人中心/配置接口一律不注入账号，绝不向客户端暴露登录信息。
	noAccount := !isDynCKC && !isRelayIdentity && ad.IsNoAccountPath(r, pathStr, sub, clientType, shareMode)
	if shareMode == "stealth" && !isPlay && !isRelayIdentity {
		noAccount = true
	}
	// 公网多用户授权门控：开启 EnforceDeviceAuth 后，未携带强设备ID或未授权/无配额/已过期设备在取流及身份同步阶段直接硬阻断（403 拒绝，不回源上游），
	// 同时已由 TouchWithOptions 将强设备记入 pending 池供用户同网络自助认领（weak: 绝不落库）。
	if isPlay || isRelayIdentity {
		nowMs := time.Now().UnixMilli()
		blockedNow := dbSnap.EnforceDeviceAuth && (weak || dev == nil || !e.Store.CheckDeviceAuthorizedForPlay(dev, ad.ID(), clientType, nowMs))
		if !weak && dev != nil {
			e.Store.Write(func(db *store.DB) {
				for _, d := range db.Devices {
					if d.ID == dev.ID {
						d.LastPlaySeen = nowMs
						if blockedNow {
							d.Blocked++
						}
						break
					}
				}
			})
		}
		if blockedNow {
			devID := ""
			if dev != nil {
				devID = dev.ID
			}
			log.Printf("[AUTH-HARD-BLOCK] platform=%s client=%s dev=%s weak=%v ip=%s path=%s", ad.ID(), clientType, devID, weak, ip, barePath)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Relay-Platform", ad.ID())
			w.Header().Set("X-Relay-Client", clientType)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":-403,"message":"device unauthorized"}`))
			return
		}
	}
	var acc *store.Account
	if shareMode != "off" && !noAccount {
		acc = e.Store.PickAccount(ad.ID(), clientType, dev)
	}
	if isRelayIdentity {
		devID := ""
		if acc != nil {
			if p, ok := ad.(interface{ AccountDefaultDeviceID(*store.Account) string }); ok {
				devID = p.AccountDefaultDeviceID(acc)
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Relay-Platform", ad.ID())
		w.Header().Set("X-Relay-Client", clientType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"deviceId":` + strconv.Quote(devID) + `}`))
		return
	}

	ctx := &RequestContext{
		Req:             r,
		ClientType:      clientType,
		Sub:             sub,
		Target:          target,
		BarePath:        barePath,
		PathKey:         pathKey,
		PathRoutePrefix: pathRoutePrefix,
		ShareMode:       shareMode,
		QualityMode: dbSnap.QualityMode,
		Account:     acc,
		NoAccount:   noAccount,
	}

	fwdURL := ad.RewriteURL(pathStr, ctx)
	area := proxy.PickRegion(pathStr)
	client, _ := e.Egress.ClientFor(&dbSnap, area)
	ctx.HTTPClient = client

	cacheable := dbSnap.CacheOn && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		ad.IsCacheablePath(r, barePath, clientType) && !ad.IsNoCachePath(r, barePath, clientType)
	cacheKey := ad.ID() + "|" + clientType + "|" + sub + "|" + area + "|" + fwdURL
	if cacheable {
		if hit, ok := e.Cache.Get(cacheKey); ok {
			e.Metrics.IncCache(true)
			e.Store.TodayStat(false, true)
			for k, vals := range hit.Headers {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("X-Relay-Cache", "hit")
			w.WriteHeader(hit.Status)
			_, _ = w.Write(hit.Body)
			return
		}
		e.Metrics.IncCache(false)
	}

	var bodyBytes []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		bodyBytes, _ = io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		ctx.ReqBody = append([]byte(nil), bodyBytes...)
		bodyBytes = ad.RewriteBody(bodyBytes, r.Header.Get("Content-Type"), ctx)
	}

	// SSRF / Authority 注入防护：严格校验 target 与 fwdURL，防止 @evil.com 或 //evil.com 劫持池内 Cookie
	if target == "" || strings.ContainsAny(target, "/@:\\ \t\r\n") {
		http.Error(w, `{"code":-400,"message":"invalid upstream target"}`, http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(fwdURL, "/") || strings.HasPrefix(fwdURL, "//") || strings.HasPrefix(fwdURL, "/\\") {
		http.Error(w, `{"code":-400,"message":"invalid request path"}`, http.StatusBadRequest)
		return
	}
	// 清理残留的 /_rk/<key> 路径前缀与 Query 中的 _rk 参数，禁止透传给上游
	for strings.HasPrefix(fwdURL, "/_rk/") {
		rkRest := fwdURL[len("/_rk/"):]
		if idx := strings.IndexByte(rkRest, '/'); idx > 0 {
			fwdURL = rkRest[idx:]
		} else if idx := strings.IndexByte(rkRest, '?'); idx > 0 {
			fwdURL = "/" + rkRest[idx:]
		} else {
			fwdURL = "/"
		}
	}
	if strings.Contains(fwdURL, "_rk=") {
		fwdURL = stripQueryParam(fwdURL, "_rk")
	}

	upURL := upScheme + "://" + target + fwdURL
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL, bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, `{"code":-502,"message":"bad upstream request"}`, http.StatusBadGateway)
		return
	}
	upReq.Header = r.Header.Clone()
	ad.RewriteHeaders(upReq.Header, ctx)
	upReq.Host = target

	t0 := time.Now()
	resp, err := client.Do(upReq)
	e.Metrics.RecordLatency(time.Since(t0).Milliseconds())
	if err != nil {
		e.Metrics.RecordResult(false)
		http.Error(w, `{"code":-502,"message":"upstream failed"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	e.Metrics.RecordResult(ok)
	if ok {
		e.Store.TodayStat(false, true)
	}
	if isPlay {
		log.Printf("[PLAY] platform=%s client=%s port=%d path=%s status=%d hasAcc=%v", ad.ID(), clientType, localPort, barePath, resp.StatusCode, acc != nil)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isBin := strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "image/") || strings.Contains(ct, "octet-stream")
	doScrub := shareMode == "stealth" && !isBin && (resp.ContentLength <= 0 || resp.ContentLength < 3*1024*1024)

	if !doScrub && !cacheable {
		for k, vals := range resp.Header {
			// 绝不向客户端透传 Set-Cookie（防止池内 VIP 登录态泄露），并剥离 X-Verity（避免 /_rk/<key> 前缀或响应篡改触发客户端 2010703 校验失败）
			if strings.EqualFold(k, "Set-Cookie") || strings.EqualFold(k, "X-Verity") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("X-Relay-Platform", ad.ID())
		w.Header().Set("X-Relay-Client", clientType)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 6*1024*1024))
	if err != nil {
		http.Error(w, `{"code":-502,"message":"read upstream failed"}`, http.StatusBadGateway)
		return
	}

	out := respBytes
	ce := strings.ToLower(resp.Header.Get("Content-Encoding"))
	if doScrub && len(out) > 0 {
		plain := out
		wasGzip := strings.Contains(ce, "gzip")
		if wasGzip {
			if gr, err := gzip.NewReader(bytes.NewReader(out)); err == nil {
				// 限制最大解压体积 8MB，防止 Zip Bomb 耗尽内存
				if dec, err := io.ReadAll(io.LimitReader(gr, 8*1024*1024)); err == nil {
					plain = dec
				}
				_ = gr.Close()
			}
		}
		scrubbed := ad.ScrubResponse(plain, ct, ctx)
		if wasGzip {
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = gw.Write(scrubbed)
			_ = gw.Close()
			out = buf.Bytes()
		} else {
			out = scrubbed
		}
	}

	outHdr := resp.Header.Clone()
	outHdr.Del("Content-Length")
	outHdr.Del("Transfer-Encoding")
	outHdr.Del("X-Verity")
	if shareMode == "stealth" {
		outHdr.Del("Set-Cookie")
	}
	if cacheable && ok {
		e.Cache.Set(cacheKey, resp.StatusCode, outHdr, out, 60*time.Second)
	}
	for k, vals := range outHdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Relay-Platform", ad.ID())
	w.Header().Set("X-Relay-Client", clientType)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}

func stripQueryParam(rawURL, key string) string {
	idx := strings.IndexByte(rawURL, '?')
	if idx < 0 {
		return rawURL
	}
	bare, qs := rawURL[:idx], rawURL[idx+1:]
	parts := strings.Split(qs, "&")
	kept := make([]string, 0, len(parts))
	prefix := key + "="
	for _, p := range parts {
		if !strings.HasPrefix(p, prefix) && p != key {
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		return bare
	}
	return bare + "?" + strings.Join(kept, "&")
}

func parseDynamicTarget(p, prefix string) (scheme, host, origPath string, ok bool) {
	rest := strings.TrimPrefix(p, prefix)
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 {
		return "", "", "", false
	}
	scheme = strings.ToLower(strings.TrimSpace(parts[0]))
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	host = strings.ToLower(strings.TrimSpace(parts[1]))
	if host == "" || strings.ContainsAny(host, "/@:\\ \t\r\n") || strings.Contains(host, "..") {
		return "", "", "", false
	}
	if len(parts) == 3 && parts[2] != "" {
		origPath = "/" + parts[2]
	} else {
		origPath = "/"
	}
	return scheme, host, origPath, true
}

// resolveSubForDynamicHost 在 /_ckc/ 或 /__host/ 解包出真实上游域名 dynHost 后，
// 按确定性规则反查并同步 ctx.Sub（避免统一 8601 端口保留初始随机池 key 如 precache/passport 导致鉴权/去账误判）。
func resolveSubForDynamicHost(ad PlatformAdapter, clientType, dynHost, dynPath string, r *http.Request) string {
	lowHost := strings.ToLower(dynHost)
	upstreams := ad.Upstreams()
	scopes := make([]string, 0, 3)
	if clientType != "" {
		scopes = append(scopes, clientType)
	}
	for _, s := range []string{"app", "tv"} {
		if s != clientType {
			scopes = append(scopes, s)
		}
	}
	for _, sc := range scopes {
		pool := upstreams[sc]
		if len(pool) == 0 {
			continue
		}
		var matches []string
		for k, v := range pool {
			if strings.EqualFold(v, lowHost) {
				matches = append(matches, k)
			}
		}
		if len(matches) > 0 {
			sort.Strings(matches)
			for _, k := range matches {
				if strings.HasPrefix(lowHost, strings.ToLower(k)+".") {
					return k
				}
			}
			return matches[0]
		}
	}
	if r != nil && r.URL != nil {
		rClone := r.Clone(r.Context())
		rClone.Host = dynHost
		rClone.URL.Path = dynPath
		if candSub, candTarget := ad.ResolveUpstream(rClone, clientType, PortMeta{
			PlatformID: ad.ID(),
			ClientType: clientType,
		}); strings.EqualFold(candTarget, lowHost) && candSub != "" {
			return candSub
		}
	}
	if dot := strings.IndexByte(lowHost, '.'); dot > 0 {
		return lowHost[:dot]
	}
	return lowHost
}

func parsePrefixedHostPath(p, prefix string) (host, origPath string, ok bool) {
	rest := strings.TrimPrefix(p, prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSpace(parts[0]))
	if host == "" || strings.ContainsAny(host, "/@:\\ \t\r\n") || strings.Contains(host, "..") {
		return "", "", false
	}
	if len(parts) == 2 && parts[1] != "" {
		origPath = "/" + parts[1]
	} else {
		origPath = "/"
	}
	return host, origPath, true
}

const (
	xmlContentType  = "application/xml; charset=utf-8"
	jsonContentType = "application/json; charset=utf-8"
)

func hasAnyPrefixFold(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func containsAnyFold(s string, kws ...string) bool {
	for _, kw := range kws {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// adStubResponse 识别各视频/音乐平台 TV/App 广告与第三方追踪请求，并返回符合对应客户端解析预期的空响应体。
func adStubResponse(adapterID, targetHost string, r *http.Request, barePath string) (contentType, body string, matched bool) {
	lowHost := strings.ToLower(r.Host + " " + targetHost)
	lowPath := strings.ToLower(barePath)
	isExplicitAd := false
	if strings.HasPrefix(lowPath, "/__ad/") {
		isExplicitAd = true
		if adHost, adPath, ok := parsePrefixedHostPath(lowPath, "/__ad/"); ok {
			lowHost = adHost
			lowPath = adPath
		}
	}
	lowAll := lowHost + " " + lowPath

	if isExplicitAd && (strings.HasSuffix(lowPath, ".xml") || strings.Contains(lowAll, "vast")) {
		return xmlContentType, `<VAST version="2.0"/>`, true
	}

	// 腾讯视频 / 云视听极光广告屏蔽
	rawQuery := ""
	cb := ""
	if r != nil && r.URL != nil {
		rawQuery = strings.ToLower(r.URL.RawQuery)
		if v := strings.TrimSpace(r.URL.Query().Get("callback")); isSafeJsonpIdent(v) {
			cb = v
		} else if v := strings.TrimSpace(r.URL.Query().Get("jsonp")); isSafeJsonpIdent(v) {
			cb = v
		}
	}
	if containsAnyFold(lowHost,
		"lives.l.qq.com", "livep.l.qq.com", "livew.l.qq.com", "news.l.qq.com",
		"p.l.qq.com", "c.l.qq.com", "dp3.qq.com",
		"ttc.gdt.qq.com", "xs.gdt.qq.com", "v.gdt.qq.com", "mi.gdt.qq.com", "t.gdt.qq.com",
		"news-l.play.aiseet.atianqi.com", "p-l.play.aiseet.atianqi.com", "c-l.play.aiseet.atianqi.com",
		"adsmind.",
	) || (adapterID == "txsp" && hasAnyPrefixFold(lowPath, "/livemsg", "/getvmind", "/diffvmind", "/ping", "/lclick", "/dynamic/", "/qqnews/", "/style_factory", "/pre_product/style_factory")) {
		if cb != "" {
			return "application/javascript; charset=utf-8", cb + `({"code":0,"ret":0,"data":{},"adlist":[],"slots":[]});`, true
		}
		if containsAnyFold(lowPath+" "+rawQuery, ".xml", "otype=xml", "/getvmind", "/diffvmind") ||
			(containsAnyFold(lowHost, "l.qq.com", ".play.aiseet.atianqi.com") && !containsAnyFold(lowPath+" "+rawQuery, ".json", "otype=json")) {
			return xmlContentType, `<root><adlist/></root>`, true
		}
		return jsonContentType, `{"code":0,"ret":0,"data":{},"adlist":[],"slots":[]}`, true
	}

	// 带 /__ad/ 前缀的显式广告请求必须兜底短路，严禁透传至上游域名
	if isExplicitAd {
		if strings.HasSuffix(lowPath, ".xml") || strings.Contains(lowAll, "vast") {
			return xmlContentType, `<VAST version="2.0"/>`, true
		}
		return jsonContentType, `{"err_code":0,"code":0,"ret":0,"data":[],"ads":[],"slots":[]}`, true
	}

	return "", "", false
}

func noUpdatePayloadFor(_ string) string {
	return `{"ret":0,"code":0,"msg":"ok","has_update":false,"data":{}}`
}

// updateStubResponse 统一屏蔽应用/插件/热修复/版本更新检测，返回“已是最新”响应，杜绝弹窗提示升级。
func updateStubResponse(adapterID, targetHost string, r *http.Request, barePath string, _ []byte) (string, string, bool) {
	lowHost := strings.ToLower(targetHost)
	lowPath := strings.ToLower(barePath)
	rawQuery := ""
	if r != nil && r.URL != nil {
		rawQuery = strings.ToLower(r.URL.RawQuery)
	}

	// 1. 改包重定向至中转的纯升级域名统一使用 /__upd/<orig_host>/... 前缀
	if strings.HasPrefix(lowPath, "/__upd/") {
		return jsonContentType, noUpdatePayloadFor(adapterID), true
	}

	if adapterID == "txsp" {
		if containsAnyFold(lowHost, "version.tgpa.qq.com", "rconfig.qq.com") ||
			hasAnyPrefixFold(lowPath, "/trpc.rconfig.task_svr.getconfigservice/nativeloadpatch", "/i-tvbin/upgrade") ||
			strings.Contains(rawQuery, "check_xwalk_update") {
			return jsonContentType, noUpdatePayloadFor("txsp"), true
		}
	}
	return "", "", false
}

func isSafeJsonpIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.'
		if !isValid {
			return false
		}
	}
	return true
}
