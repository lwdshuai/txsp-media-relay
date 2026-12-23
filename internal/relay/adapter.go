package relay

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"media-relay-go/internal/device"
	"media-relay-go/internal/store"
)

type PortMeta struct {
	PlatformID string
	Sub        string
	ClientType string // "tv" | "app"
}

type HostPattern struct {
	Re         *regexp.Regexp
	Sub        string
	ClientType string
}

type RequestContext struct {
	Req             *http.Request
	ClientType      string
	Sub             string
	Target          string
	BarePath        string
	PathKey         string
	PathRoutePrefix string
	ShareMode       string
	QualityMode     string
	Account         *store.Account
	NoAccount       bool
	ReqBody         []byte
	HTTPClient      *http.Client
}

// PathRoute 描述统一单业务端口模式下从 URL 前缀 /_p/<platform>/<clientType>/<sub> 解析出的路由目标。
type PathRoute = device.PathRoute

// StripPathRoute 从请求路径前缀剥离统一业务路由 /_p/<platform>/<clientType>/<sub>/...。
func StripPathRoute(r *http.Request) (PathRoute, bool) {
	return device.StripPathRoute(r)
}

type CheckResult struct {
	Valid     bool
	UID       string
	Name      string
	VIP       bool
	VIPLabel  string
	ExpiresAt int64
	Face      string
	Reason    string
}

type PlatformAdapter interface {
	ID() string
	Name() string
	DefaultPorts() map[int]PortMeta
	Upstreams() map[string]map[string]string
	DetectClientType(r *http.Request, meta PortMeta) string
	ResolveUpstream(r *http.Request, clientType string, meta PortMeta) (sub string, target string)
	IsPlayurl(r *http.Request, barePath string, clientType string) bool
	IsDeviceTelemetry(r *http.Request, barePath string) bool
	IsNoAccountPath(r *http.Request, pathStr, sub, clientType, shareMode string) bool
	IsCacheablePath(r *http.Request, barePath, clientType string) bool
	IsNoCachePath(r *http.Request, barePath, clientType string) bool
	RewriteHeaders(h http.Header, ctx *RequestContext)
	RewriteURL(rawURL string, ctx *RequestContext) string
	RewriteBody(body []byte, contentType string, ctx *RequestContext) []byte
	ScrubResponse(body []byte, contentType string, ctx *RequestContext) []byte
	RedactURL(rawURL string) string
	CheckAccount(ctx context.Context, client *http.Client, acc *store.Account) CheckResult
	RefreshAccount(ctx context.Context, client *http.Client, acc *store.Account) (bool, string)
}

type BaseAdapter struct {
	id           string
	name         string
	defaultPorts map[int]PortMeta
	upstreams    map[string]map[string]string // "tv"|"app" -> sub -> host
	hostPatterns []HostPattern
	authCookieRe *regexp.Regexp
}

func NewBaseAdapter(
	id, name string,
	defaultPorts map[int]PortMeta,
	upstreams map[string]map[string]string,
	hostPatterns []HostPattern,
	authCookieRe *regexp.Regexp,
) BaseAdapter {
	return BaseAdapter{
		id:           id,
		name:         name,
		defaultPorts: defaultPorts,
		upstreams:    upstreams,
		hostPatterns: hostPatterns,
		authCookieRe: authCookieRe,
	}
}

func (b *BaseAdapter) ID() string                          { return b.id }
func (b *BaseAdapter) Name() string                        { return b.name }
func (b *BaseAdapter) DefaultPorts() map[int]PortMeta      { return b.defaultPorts }
func (b *BaseAdapter) Upstreams() map[string]map[string]string { return b.upstreams }

func (b *BaseAdapter) DetectClientType(r *http.Request, meta PortMeta) string {
	forced := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Relay-Client")))
	if forced == "tv" || forced == "app" {
		return forced
	}
	if meta.ClientType == "tv" || meta.ClientType == "app" {
		return meta.ClientType
	}
	host := strings.ToLower(strings.Split(r.Host, ":")[0])
	for _, p := range b.hostPatterns {
		if p.Re.MatchString(host) && p.ClientType != "" {
			return p.ClientType
		}
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	if strings.Contains(ua, "tv") || strings.Contains(ua, "ott") || strings.Contains(ua, "box") ||
		strings.Contains(ua, "ktcp") {
		return "tv"
	}
	return "app"
}

func (b *BaseAdapter) ResolveUpstream(r *http.Request, clientType string, meta PortMeta) (string, string) {
	host := strings.ToLower(strings.Split(r.Host, ":")[0])
	sub := meta.Sub
	for _, p := range b.hostPatterns {
		if p.Re.MatchString(host) && p.Sub != "" {
			sub = p.Sub
			break
		}
	}
	pool := b.upstreams[clientType]
	if len(pool) == 0 {
		pool = b.upstreams["tv"]
	}
	if len(pool) == 0 {
		pool = b.upstreams["app"]
	}
	if sub == "" || pool[sub] == "" {
		hostSub := strings.Split(host, ".")[0]
		if pool[hostSub] != "" {
			sub = hostSub
		} else {
			sub = pickDefaultPoolSub(pool)
		}
	}
	return sub, pool[sub]
}

var preferredDefaultPoolSubs = []string{"api", "cache", "ups", "play", "mobile", "vv", "u", "interface", "data"}

func pickDefaultPoolSub(pool map[string]string) string {
	for _, k := range preferredDefaultPoolSubs {
		if pool[k] != "" {
			return k
		}
	}
	keys := make([]string, 0, len(pool))
	for k, v := range pool {
		if v != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	return keys[0]
}

func (b *BaseAdapter) IsPlayurl(r *http.Request, barePath, clientType string) bool { return false }

func (b *BaseAdapter) IsDeviceTelemetry(r *http.Request, barePath string) bool {
	low := strings.ToLower(barePath + " " + r.Host)
	for _, kw := range []string{
		"beacon.qq.com", "btrace.qq.com", "h.trace.qq.com", "creport", "rmonitor",
		"/log/web", "heartbeat", "device/report", "dev_report",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (b *BaseAdapter) IsNoAccountPath(r *http.Request, pathStr, sub, clientType, shareMode string) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	bare := strings.Split(pathStr, "?")[0]
	if strings.Contains(accept, "text/html") || strings.HasSuffix(strings.ToLower(bare), ".html") {
		return true
	}
	return false
}

func (b *BaseAdapter) IsCacheablePath(r *http.Request, barePath, clientType string) bool { return false }

func (b *BaseAdapter) IsNoCachePath(r *http.Request, barePath, clientType string) bool {
	low := strings.ToLower(barePath)
	for _, kw := range []string{"login", "passport", "refresh", "logout", "token", "auth", "play", "vinfo", "vkey", "ups", "source"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (b *BaseAdapter) StripAuthCookies(cookieStr string) string {
	if cookieStr == "" || b.authCookieRe == nil {
		return cookieStr
	}
	parts := strings.Split(cookieStr, ";")
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		eq := strings.IndexByte(p, '=')
		k := p
		if eq > 0 {
			k = strings.TrimSpace(p[:eq])
		}
		if !b.authCookieRe.MatchString(k) {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "; ")
}

func (b *BaseAdapter) RewriteHeaders(h http.Header, ctx *RequestContext) {
	h.Del("X-Relay-Token")
	h.Del("X-Relay-Key")
	h.Del("X-API-Key")
	h.Del("X-Dev-Token")
	h.Del("X-Relay-Platform")
	h.Del("X-Relay-Client")
	h.Del("X-Relay-Device")
	h.Del("X-Relay-OS")
	h.Del("X-Relay-Model")
	h.Del("X-Relay-Port")
	h.Del("Content-Length")
	// 屏蔽真实客户端设备 ID 头，防止多设备同号风控；若账号绑定了固定 DeviceProfile 则统一替换
	for _, dk := range []string{"X-Device-Id", "Device-Id", "Display-Id", "X-Oaid", "X-Imei", "X-Mac", "X-Android-Id"} {
		h.Del(dk)
	}
	if !ctx.NoAccount && ctx.Account != nil && len(ctx.Account.DeviceProfile) > 0 {
		if v := ctx.Account.DeviceProfile["device_id"]; v != "" {
			h.Set("X-Device-Id", v)
		}
	}
	if ctx.Target != "" {
		h.Set("Host", ctx.Target)
	}
	if ctx.NoAccount {
		h.Del("Cookie")
		return
	}
	clientCookie := h.Get("Cookie")
	if ctx.ShareMode == "stealth" {
		clientCookie = b.StripAuthCookies(clientCookie)
	}
	if ctx.Account != nil && ctx.Account.Cookie != "" {
		if clientCookie != "" {
			h.Set("Cookie", clientCookie+"; "+ctx.Account.Cookie)
		} else {
			h.Set("Cookie", ctx.Account.Cookie)
		}
	} else if clientCookie != "" {
		h.Set("Cookie", clientCookie)
	} else {
		h.Del("Cookie")
	}
}

func (b *BaseAdapter) RewriteURL(rawURL string, ctx *RequestContext) string { return rawURL }
func (b *BaseAdapter) RewriteBody(body []byte, contentType string, ctx *RequestContext) []byte {
	return body
}
func (b *BaseAdapter) ScrubResponse(body []byte, contentType string, ctx *RequestContext) []byte {
	return body
}
func (b *BaseAdapter) RedactURL(rawURL string) string { return rawURL }

func (b *BaseAdapter) CheckAccount(ctx context.Context, client *http.Client, acc *store.Account) CheckResult {
	if acc == nil || (acc.Cookie == "" && len(acc.Tokens) == 0) {
		return CheckResult{Valid: false, Reason: "empty credentials"}
	}
	return CheckResult{Valid: true, UID: acc.UID, Name: acc.Name, VIP: acc.VIP, VIPLabel: acc.VIPLabel}
}

func (b *BaseAdapter) RefreshAccount(ctx context.Context, client *http.Client, acc *store.Account) (bool, string) {
	return false, "not implemented"
}

type Registry struct {
	adapters map[string]PlatformAdapter
	order    []string
	portMap  map[int]PortMeta
}

func NewRegistry() *Registry {
	return &Registry{
		adapters: make(map[string]PlatformAdapter),
		portMap:  make(map[int]PortMeta),
	}
}

func (rg *Registry) Register(a PlatformAdapter) {
	id := a.ID()
	if _, exists := rg.adapters[id]; !exists {
		rg.order = append(rg.order, id)
	}
	rg.adapters[id] = a
	for p, meta := range a.DefaultPorts() {
		meta.PlatformID = id
		rg.portMap[p] = meta
	}
}

func (rg *Registry) Get(id string) PlatformAdapter { return rg.adapters[id] }

func (rg *Registry) List() []PlatformAdapter {
	out := make([]PlatformAdapter, 0, len(rg.order))
	for _, id := range rg.order {
		out = append(out, rg.adapters[id])
	}
	return out
}

func (rg *Registry) AllPorts() []int {
	out := make([]int, 0, len(rg.portMap))
	for p := range rg.portMap {
		out = append(out, p)
	}
	return out
}

func (rg *Registry) HasPort(localPort int) bool {
	_, ok := rg.portMap[localPort]
	return ok
}

func (rg *Registry) Resolve(r *http.Request, localPort int) (PlatformAdapter, string, string, string) {
	return rg.ResolveWithRoute(r, localPort, PathRoute{})
}

func (rg *Registry) ResolveWithRoute(r *http.Request, localPort int, route PathRoute) (PlatformAdapter, string, string, string) {
	if route.Platform != "" {
		ad := rg.adapters[route.Platform]
		if ad == nil {
			return nil, "", "", ""
		}
		meta := PortMeta{
			PlatformID: route.Platform,
			ClientType: route.ClientType,
			Sub:        route.Sub,
		}
		clientType := ad.DetectClientType(r, meta)
		sub, target := ad.ResolveUpstream(r, clientType, meta)
		return ad, clientType, sub, target
	}
	var meta PortMeta
	if m, ok := rg.portMap[localPort]; ok {
		meta = m
	}
	// 安全策略：当请求打在已绑定平台的专属端口上时，严禁客户端通过 X-Relay-Platform 越权切换平台！
	var ad PlatformAdapter
	if meta.PlatformID != "" {
		ad = rg.adapters[meta.PlatformID]
	}
	if ad == nil {
		host := strings.ToLower(strings.Split(r.Host, ":")[0])
		for _, id := range rg.order {
			cand := rg.adapters[id]
			if ba, ok := cand.(interface{ MatchHost(string) bool }); ok && ba.MatchHost(host) {
				ad = cand
				break
			}
		}
	}
	if ad == nil {
		ad = rg.adapters["txsp"]
	}
	if ad == nil && len(rg.order) > 0 {
		ad = rg.adapters[rg.order[0]]
	}
	clientType := ad.DetectClientType(r, meta)
	sub, target := ad.ResolveUpstream(r, clientType, meta)
	return ad, clientType, sub, target
}

func ParseLocalPort(r *http.Request) int {
	// 安全策略：严禁信任客户端传入的 X-Relay-Port 头，仅信任真实监听端口上下文。
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(interface{ String() string }); ok && addr != nil {
		s := addr.String()
		if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
			if v, err := strconv.Atoi(s[idx+1:]); err == nil {
				return v
			}
		}
	}
	return 0
}

// LooksLikeJSON 判断响应是否为 JSON 负载：上游常将 JSON 标为 text/plain，
// 只要正文（去除前导空白与 UTF-8 BOM）以 '{' 或 '[' 开头即可安全尝试 JSON 解析与去广告。
func LooksLikeJSON(body []byte, contentType string) bool {
	if len(body) == 0 {
		return false
	}
	if strings.Contains(strings.ToLower(contentType), "json") {
		return true
	}
	trimmed := bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}
