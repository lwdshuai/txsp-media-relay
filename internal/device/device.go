package device

import (
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"media-relay-go/internal/store"
)

var (
	macRe       = regexp.MustCompile(`^[0-9a-fA-F]{12}$`)
	hex32Re     = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	hardGateRe  = regexp.MustCompile(`(?i)(playurl|player/|getvinfo|getvkey|batchvinfo|jgauth|playable|/play)`)
	uaBuildRe   = regexp.MustCompile(`(?i);\s*([A-Za-z0-9][A-Za-z0-9_\- ]{1,28})\s+Build/`)
	uaHarmonyRe = regexp.MustCompile(`(?i)(?:OpenHarmony|HarmonyOS)[^\n;]*?(?:\([^)]*\))?;\s*([A-Za-z0-9][A-Za-z0-9_\-]{2,24})\s*\)`)
)

type rlBucket struct {
	count   int
	resetAt int64
}

type Manager struct {
	mu      sync.Mutex
	buckets map[string]*rlBucket
}

func NewManager() *Manager {
	return &Manager{buckets: make(map[string]*rlBucket)}
}

func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.TrimPrefix(host, "::ffff:")
	// 仅当显式开启 TRUST_PROXY=1 且连接来自回环反代时才采信 X-Forwarded-For / X-Real-IP，
	// 防止外部客户端伪造 XFF 头绕过 IP 黑名单、限流和暴力破解锁定。
	if os.Getenv("TRUST_PROXY") == "1" && (host == "127.0.0.1" || host == "::1") {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return strings.TrimPrefix(first, "::ffff:")
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return strings.TrimPrefix(xri, "::ffff:")
		}
	}
	return host
}

// StripPathRelayKey 若请求路径以 /_rk/<key> 开头，则提取 key 并原地剥离路径前缀，避免透传给上游。
func StripPathRelayKey(r *http.Request) (pathKey string) {
	if r == nil || r.URL == nil {
		return ""
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/_rk/") {
		return ""
	}
	rest := strings.TrimPrefix(p, "/_rk/")
	var stripped string
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		pathKey = rest[:idx]
		stripped = rest[idx:]
		if stripped == "" {
			stripped = "/"
		}
	} else {
		pathKey = rest
		stripped = "/"
	}
	if pathKey == "" {
		return ""
	}
	r.URL.Path = stripped
	if r.URL.RawPath != "" && strings.HasPrefix(r.URL.RawPath, "/_rk/") {
		rawRest := strings.TrimPrefix(r.URL.RawPath, "/_rk/")
		if idx := strings.IndexByte(rawRest, '/'); idx >= 0 {
			r.URL.RawPath = rawRest[idx:]
			if r.URL.RawPath == "" {
				r.URL.RawPath = "/"
			}
		} else {
			r.URL.RawPath = "/"
		}
	}
	return pathKey
}

// PathRoute 描述统一单业务端口模式下从 URL 前缀 /_p/<platform>/<clientType>/<sub> 解析出的路由目标。
type PathRoute struct {
	Platform   string
	ClientType string
	Sub        string
}

// StripPathRoute 从请求路径前缀剥离统一业务路由 /_p/<platform>/<clientType>/<sub>/...。
// 其中 <sub> 为 "_" 时代表由适配器自行推导子域名；同时同步维护 r.URL.Path 与 r.URL.RawPath。
func StripPathRoute(r *http.Request) (PathRoute, bool) {
	if r == nil || r.URL == nil {
		return PathRoute{}, false
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/_p/") {
		return PathRoute{}, false
	}
	rest := strings.TrimPrefix(p, "/_p/")
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) < 3 {
		return PathRoute{}, false
	}
	plat, ct, sub := parts[0], parts[1], parts[2]
	if plat == "" || (ct != "app" && ct != "tv") || sub == "" {
		return PathRoute{}, false
	}
	stripped := "/"
	if len(parts) == 4 && parts[3] != "" {
		stripped = "/" + parts[3]
	}
	r.URL.Path = stripped
	if r.URL.RawPath != "" && strings.HasPrefix(r.URL.RawPath, "/_p/") {
		rawRest := strings.TrimPrefix(r.URL.RawPath, "/_p/")
		rawParts := strings.SplitN(rawRest, "/", 4)
		if len(rawParts) == 4 && rawParts[3] != "" {
			r.URL.RawPath = "/" + rawParts[3]
		} else {
			r.URL.RawPath = "/"
		}
	}
	if sub == "_" {
		sub = ""
	}
	return PathRoute{Platform: plat, ClientType: ct, Sub: sub}, true
}

// VerifyRelayKeyWithPath 校验客户端鉴权密钥（支持 X-Relay-Key / X-API-Key / Query _rk / 路径 /_rk/<key>）。
func VerifyRelayKeyWithPath(r *http.Request, expected, pathKey string) bool {
	if expected == "" {
		return false
	}
	cand := strings.TrimSpace(r.Header.Get("X-Relay-Key"))
	if cand == "" {
		cand = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if cand == "" {
		cand = strings.TrimSpace(r.URL.Query().Get("_rk"))
	}
	if cand == "" {
		cand = strings.TrimSpace(pathKey)
	}
	if cand == "" && r != nil && r.URL != nil && strings.HasPrefix(r.URL.Path, "/_rk/") {
		rest := strings.TrimPrefix(r.URL.Path, "/_rk/")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			cand = strings.TrimSpace(rest[:idx])
		} else {
			cand = strings.TrimSpace(rest)
		}
	}
	if cand == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cand), []byte(expected)) == 1
}

// VerifyRelayKey 使用恒定时间比对校验客户端携带的接口鉴权密钥（支持 X-Relay-Key / X-API-Key / Query _rk / 路径 /_rk/<key>）。
func VerifyRelayKey(r *http.Request, expected string) bool {
	return VerifyRelayKeyWithPath(r, expected, "")
}

func ExtractDeviceID(r *http.Request) (id string, weak bool) {
	return ExtractDeviceIDWithBody(r, nil)
}

// ExtractDeviceIDWithBody 按 Query -> Header -> POST小请求体(Form/JSON) -> Cookie 兜底提取强设备标识，防止退化为易变的弱指纹。
func ExtractDeviceIDWithBody(r *http.Request, body []byte) (id string, weak bool) {
	if r == nil {
		return "weak:0000000000000000", true
	}
	// 最高优先级：自定义统一硬件标识头（如鸿蒙/Android客户端显式注入的 X-Relay-Device）
	if v := strings.TrimSpace(r.Header.Get("X-Relay-Device")); isValidDevVal(v) {
		return canonicalizeDeviceID("x-relay-device", v), false
	}

	var qLower map[string]string
	if r.URL != nil {
		q := r.URL.Query()
		if len(q) > 0 {
			qLower = make(map[string]string, len(q))
			for k, vals := range q {
				if len(vals) > 0 {
					lk := strings.ToLower(strings.TrimSpace(k))
					if _, exists := qLower[lk]; !exists {
						qLower[lk] = strings.TrimSpace(vals[0])
					}
				}
			}
		}
	}

	// 0. 跨载体最高稳定性字段（QIMEI36 / QIMEI / VDEVICE_QIMEI36）：
	highStableKeys := []string{"qimei36", "qimei", "vdevice_qimei36"}
	for _, key := range highStableKeys {
		if v := qLower[key]; isValidDevVal(v) {
			return canonicalizeDeviceID(key, v), false
		}
	}
	for _, hk := range []string{"Qimei36", "X-Qimei36", "Qimei", "X-Qimei"} {
		if v := strings.TrimSpace(r.Header.Get(hk)); isValidDevVal(v) {
			return canonicalizeDeviceID(strings.ToLower(hk), v), false
		}
	}
	if len(body) > 0 {
		for _, key := range highStableKeys {
			if v := extractFieldFromBody(body, key); isValidDevVal(v) {
				return canonicalizeDeviceID(key, v), false
			}
		}
	}

	// 1. 其余 URL Query 强指纹
	for _, key := range []string{"oaid", "device_id", "deviceid", "did", "mac", "guid"} {
		if v := qLower[key]; isValidDevVal(v) {
			normKey := key
			if normKey == "deviceid" {
				normKey = "device_id"
			}
			return canonicalizeDeviceID(normKey, v), false
		}
	}

	// 3. 其余 HTTP Header 强指纹
	for _, hk := range []string{
		"Device-Id", "X-Device-Id", "X-Guid",
	} {
		if v := strings.TrimSpace(r.Header.Get(hk)); isValidDevVal(v) {
			return canonicalizeDeviceID(strings.ToLower(hk), v), false
		}
	}

	// 4. POST 请求体（JSON 递归 / 嵌套 Form）
	if len(body) > 0 {
		for _, key := range []string{"oaid", "device_id", "deviceid", "did", "guid", "abuserid"} {
			if v := extractFieldFromBody(body, key); isValidDevVal(v) {
				if key == "abuserid" {
					return "guid:" + v, false
				}
				normKey := key
				if normKey == "deviceid" {
					normKey = "device_id"
				}
				return canonicalizeDeviceID(normKey, v), false
			}
		}
	}

	// 5. 仅提取显式硬件/设备 Cookie (vdevice_qimei36 / vdevice_guid)
	if ck := r.Header.Get("Cookie"); ck != "" {
		for _, ckRule := range []struct {
			cookieKey string
			normKey   string
		}{
			{"vdevice_qimei36", "qimei36"},
			{"vdevice_guid", "guid"},
		} {
			if v := extractCookieField(ck, ckRule.cookieKey); isValidDevVal(v) {
				return canonicalizeDeviceID(ckRule.normKey, v), false
			}
		}
	}

	// 无强标识时按 IP + UA 生成弱指纹
	ua := r.Header.Get("User-Agent")
	sum := sha1.Sum([]byte(ClientIP(r) + "|" + ua))
	return "weak:" + hex.EncodeToString(sum[:8]), true
}

func isValidDevVal(v string) bool {
	if len(v) < 2 || len(v) > 128 {
		return false
	}
	if strings.ContainsAny(v, " \r\n\t\"'") {
		return false
	}
	low := strings.ToLower(v)
	return low != "null" && low != "unknown" && low != "unkonw" && low != "none" && low != "nil" && low != "00000000" && low != "temporary_for_pwa_purpose"
}

// canonicalizeDeviceID 收敛同一台设备在不同接口中的硬件标识变体：
// - MAC / 32 位补零 device_id -> hw:<12hex>
// - qimei / x-qimei36 / vdevice_qimei36 统一小写 -> qimei36:<lower>
// - 32 位 hex guid 统一小写 -> guid:<lower>
func canonicalizeDeviceID(normKey, val string) string {
	val = strings.TrimSpace(val)
	switch normKey {
	case "x-relay-device":
		return "x-relay-device:" + strings.ToLower(val)
	case "qimei", "x-qimei", "x-qimei36", "qimei36", "vdevice_qimei36":
		return "qimei36:" + strings.ToLower(val)
	case "guid", "x-guid":
		if hex32Re.MatchString(val) || (len(val) == 36 && strings.Count(val, "-") == 4) {
			return "guid:" + strings.ToLower(val)
		}
		return "guid:" + val
	case "did", "device_id", "device-id", "x-device-id", "mac":
		compact := strings.ToLower(strings.NewReplacer("-", "", ":", "").Replace(val))
		if macRe.MatchString(compact) {
			return "hw:" + compact
		}
		// 12 位十六进制 MAC 后补 20 个 '0'（常见于 OTT TV 端 32 位 device_id）
		if len(compact) == 32 && strings.HasSuffix(compact, "00000000000000000000") && macRe.MatchString(compact[:12]) {
			return "hw:" + compact[:12]
		}
	}
	return normKey + ":" + val
}

func extractCookieField(cookie, key string) string {
	for _, seg := range strings.Split(cookie, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// MatchPendingNetwork 校验待授权设备与当前登录用户是否属于同一网络：
// - exact_ip（公网部署默认）：公网 IP 之间要求出口 IP 严格相同（同 Wi-Fi / 同手机热点天然一致）；
// - lan_subnet（内网调试可选）：IPv4 同 /24 子网或 IPv6 同 /64 前缀；
// - 局域网直连自动兜底：若设备与用户均来自私网/回环 IP（如 192.168.5.93 与 192.168.5.94，或本机 127.0.0.1），
//   自动允许同 /24 子网或本机回环匹配，避免局域网直连模式下无法扫描同一局域网内的电视与手机。
func MatchPendingNetwork(devIP, userIP, mode string) bool {
	devIP = strings.TrimSpace(devIP)
	userIP = strings.TrimSpace(userIP)
	if devIP == "" || userIP == "" {
		return false
	}
	if devIP == userIP {
		return true
	}
	a := net.ParseIP(devIP)
	b := net.ParseIP(userIP)
	if a == nil || b == nil {
		return false
	}
	bothPrivate := IsPrivateIP(devIP) && IsPrivateIP(userIP)
	if bothPrivate && (a.IsLoopback() || b.IsLoopback()) {
		return true
	}
	if mode != "lan_subnet" && !bothPrivate {
		return false
	}
	if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
		return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
	}
	a16, b16 := a.To16(), b.To16()
	if a16 != nil && b16 != nil {
		for i := 0; i < 8; i++ {
			if a16[i] != b16[i] {
				return false
			}
		}
		return true
	}
	return false
}

// IsPrivateIP 判断是否为 RFC1918 / 回环 / 链路本地私网 IP。
func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// ExtractPublicIP 提取设备的公网 IP：来源 IP 非私网时直接返回；否则检查反代/显式公网头。
func ExtractPublicIP(r *http.Request, remoteIP string) string {
	if net.ParseIP(strings.TrimSpace(remoteIP)) != nil && !IsPrivateIP(remoteIP) {
		return strings.TrimSpace(remoteIP)
	}
	if r != nil {
		for _, hk := range []string{"X-Public-IP", "CF-Connecting-IP", "True-Client-IP"} {
			if v := strings.TrimSpace(r.Header.Get(hk)); net.ParseIP(v) != nil && !IsPrivateIP(v) {
				return v
			}
		}
	}
	return ""
}

// ExtractLanIP 提取客户端上报的内网地址；若来源 IP 本身即为局域网私网 IP，直接返回该地址。
func ExtractLanIP(r *http.Request, remoteIP string) string {
	if r != nil {
		for _, hk := range []string{"X-Local-IP", "X-Lan-IP", "X-Client-Local-IP", "X-Real-Local-IP"} {
			if v := strings.TrimSpace(r.Header.Get(hk)); net.ParseIP(v) != nil {
				return v
			}
		}
		if r.URL != nil {
			q := r.URL.Query()
			for _, qk := range []string{"lan_ip", "local_ip", "localIp", "client_ip"} {
				if v := strings.TrimSpace(q.Get(qk)); net.ParseIP(v) != nil && IsPrivateIP(v) {
					return v
				}
			}
		}
	}
	if IsPrivateIP(remoteIP) {
		return remoteIP
	}
	return ""
}

// DetectDeviceOSAndModel 根据 UA 与端别识别设备系统（Android TV / Android / iOS / 鸿蒙 HarmonyOS / Web）及型号。
func DetectDeviceOSAndModel(ua, clientType string) (osType, model string) {
	return DetectDeviceOSAndModelWithID("", ua, clientType)
}

// DetectDeviceOSAndModelFromRequest 优先采信客户端中转专属头 (X-Relay-OS / X-Relay-Model)，
// 回退结合指纹 ID、UA 与端别精确识别鸿蒙等设备系统及机型。
func DetectDeviceOSAndModelFromRequest(r *http.Request, devID, ua, clientType string) (osType, model string) {
	osType, model = DetectDeviceOSAndModelWithID(devID, ua, clientType)
	if r == nil {
		return osType, model
	}
	ct := strings.ToLower(strings.TrimSpace(clientType))
	if hdrOS := strings.TrimSpace(r.Header.Get("X-Relay-OS")); hdrOS != "" {
		lowOS := strings.ToLower(hdrOS)
		switch {
		case strings.Contains(lowOS, "harmony") || strings.Contains(lowOS, "ohos") || strings.Contains(lowOS, "鸿蒙"):
			if ct == "tv" || strings.Contains(lowOS, "tv") {
				osType = "鸿蒙 TV"
			} else {
				osType = "鸿蒙 HarmonyOS"
			}
		case strings.Contains(lowOS, "tv"):
			osType = "Android TV"
		case strings.Contains(lowOS, "android"):
			osType = "Android"
		}
	}
	if hdrMod := strings.TrimSpace(r.Header.Get("X-Relay-Model")); hdrMod != "" && isValidDevVal(hdrMod) {
		if !strings.EqualFold(hdrMod, "HarmonyOS") && !strings.EqualFold(hdrMod, "Phone") && !strings.EqualFold(hdrMod, "Tablet") {
			model = hdrMod
		}
	}
	return osType, model
}

// DetectDeviceOSAndModelWithID 结合设备指纹 ID（如 x-relay-device:hm_...）、UA 与端别精确识别鸿蒙等设备系统及型号。
func DetectDeviceOSAndModelWithID(devID, ua, clientType string) (osType, model string) {
	if dec, err := url.QueryUnescape(ua); err == nil && dec != "" {
		ua = dec
	}
	low := strings.ToLower(strings.TrimSpace(ua))
	lowID := strings.ToLower(strings.TrimSpace(devID))
	ct := strings.ToLower(strings.TrimSpace(clientType))

	isHarmony := strings.Contains(lowID, "hm_") ||
		strings.Contains(low, "harmonyos") ||
		strings.Contains(low, "openharmony") ||
		strings.Contains(low, "arkweb") ||
		strings.Contains(low, "hmos") ||
		strings.Contains(low, "ohos") ||
		strings.Contains(low, "imgotv-hphone") ||
		strings.HasPrefix(low, "ark/")

	switch {
	case isHarmony:
		if ct == "tv" {
			osType = "鸿蒙 TV"
		} else {
			osType = "鸿蒙 HarmonyOS"
		}
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad") || strings.Contains(low, "cfnetwork") || strings.Contains(low, "darwin") || strings.Contains(low, "ios"):
		if strings.Contains(low, "ipad") {
			osType = "iPadOS"
		} else if strings.Contains(low, "appletv") || ct == "tv" {
			osType = "tvOS"
		} else {
			osType = "iOS"
		}
	case ct == "tv" || strings.Contains(low, "android tv") || strings.Contains(low, "ott") || strings.Contains(low, "ktcp"):
		osType = "Android TV"
	case strings.Contains(low, "android") || strings.Contains(low, "dalvik") || strings.Contains(low, "okhttp"):
		osType = "Android"
	case strings.Contains(low, "windows") || strings.Contains(low, "macintosh") || strings.Contains(low, "linux"):
		osType = "PC / Web"
	default:
		if ct == "tv" {
			osType = "TV 端"
		} else {
			osType = "未知系统"
		}
	}

	if m := uaHarmonyRe.FindStringSubmatch(ua); len(m) == 2 {
		cand := strings.TrimSpace(m[1])
		if !strings.EqualFold(cand, "Phone") && !strings.EqualFold(cand, "Tablet") && !strings.EqualFold(cand, "TV") {
			model = cand
		}
	}
	if model == "" {
		if m := uaBuildRe.FindStringSubmatch(ua); len(m) == 2 {
			model = strings.TrimSpace(m[1])
		} else if strings.Contains(low, "iphone") {
			model = "iPhone"
		} else if strings.Contains(low, "ipad") {
			model = "iPad"
		}
	}
	return osType, model
}

// MaskDeviceID 剥离作用域与字段名前缀（如 qimei36:/guid:/x-relay-device:hm_），仅返回部分设备 ID 本身用于安全展示。
func MaskDeviceID(id string) string {
	if _, rest, ok := strings.Cut(id, "|"); ok {
		id = rest
	}
	if _, val, ok := strings.Cut(id, ":"); ok {
		id = val
	}
	id = strings.TrimPrefix(id, "hm_")
	if len(id) <= 4 {
		return "****"
	}
	if len(id) <= 8 {
		return "****" + id[len(id)-4:]
	}
	return id[:3] + "****" + id[len(id)-4:]
}

// OpaqueDeviceRef 生成不可逆的设备不透明句柄，供用户端绑定/解绑传参而不暴露真实设备指纹前缀与原文。
func OpaqueDeviceRef(id string) string {
	sum := sha1.Sum([]byte("relay-opaque|" + id))
	return "dev_" + hex.EncodeToString(sum[:8])
}

func extractFieldFromBody(body []byte, key string) string {
	s := string(body)
	trim := strings.TrimSpace(s)
	if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
		var parsed any
		if json.Unmarshal([]byte(trim), &parsed) == nil {
			if val := searchFieldInJSON(parsed, key, 0); val != "" {
				return val
			}
		}
		return ""
	}
	return extractFieldFromQueryStr(s, key)
}

func extractFieldFromQueryStr(s, key string) string {
	for _, part := range strings.Split(s, "&") {
		if k, v, ok := strings.Cut(part, "="); ok && strings.EqualFold(strings.TrimSpace(k), key) {
			val := strings.TrimSpace(v)
			if u, err := url.QueryUnescape(val); err == nil && u != "" {
				val = strings.TrimSpace(u)
			}
			if len(val) >= 4 && len(val) <= 128 && isValidDevVal(val) {
				return val
			}
		}
	}
	return ""
}

// searchFieldInJSON 递归检索 JSON 结构中的目标设备键，并兼容嵌套在字符串值里的表单参数（如腾讯 /batchvinfo 的 requests 字典）。
func searchFieldInJSON(v any, key string, depth int) string {
	if depth > 6 || v == nil {
		return ""
	}
	switch x := v.(type) {
	case map[string]any:
		for k, raw := range x {
			if strings.EqualFold(k, key) {
				if val, ok := raw.(string); ok {
					val = strings.TrimSpace(val)
					if len(val) >= 4 && len(val) <= 128 && isValidDevVal(val) {
						return val
					}
				}
			}
		}
		for _, raw := range x {
			if sub := searchFieldInJSON(raw, key, depth+1); sub != "" {
				return sub
			}
		}
	case []any:
		for _, item := range x {
			if sub := searchFieldInJSON(item, key, depth+1); sub != "" {
				return sub
			}
		}
	case string:
		// 腾讯 /batchvinfo 等接口将每个子请求以 query string 形式作为 JSON 字符串字段值存放
		if strings.Contains(x, "=") && (strings.Contains(x, "&") || strings.HasPrefix(strings.ToLower(x), strings.ToLower(key)+"=")) {
			if val := extractFieldFromQueryStr(x, key); val != "" {
				return val
			}
		}
	}
	return ""
}

func (m *Manager) Touch(st *store.Store, r *http.Request, platform, clientType string) (*store.Device, bool) {
	return m.TouchWithAuth(st, r, nil, platform, clientType, false)
}

func (m *Manager) TouchWithBody(st *store.Store, r *http.Request, body []byte, platform, clientType string) (*store.Device, bool) {
	return m.TouchWithAuth(st, r, body, platform, clientType, false)
}

// TouchWithAuth 记录设备指纹与访问计数；当 RequireAPIKey 开启时，仅携带合法密钥的强指纹请求才允许 AutoApprove，防止未鉴权请求借 AutoApprove 自动提权。
func (m *Manager) TouchWithAuth(st *store.Store, r *http.Request, body []byte, platform, clientType string, keyOK bool) (*store.Device, bool) {
	return m.TouchWithOptions(st, r, body, platform, clientType, keyOK, true)
}

// TouchWithOptions 支持通过 allowCreate 控制是否在未找到设备时向 db.Devices 写入新记录：
// 公网多用户模式 (EnforceDeviceAuth) 下，仅在真正解析取流 (isPlay) 时才登记新设备，彻底杜绝首页/配置/广告请求污染设备表。
func (m *Manager) TouchWithOptions(st *store.Store, r *http.Request, body []byte, platform, clientType string, keyOK, allowCreate bool) (*store.Device, bool) {
	ip := ClientIP(r)
	pubIP := ExtractPublicIP(r, ip)
	lanIP := ExtractLanIP(r, ip)
	id, weak := ExtractDeviceIDWithBody(r, body)
	ua := r.Header.Get("User-Agent")
	osType, model := DetectDeviceOSAndModelFromRequest(r, id, ua, clientType)
	now := time.Now().UnixMilli()

	sameScope := func(d *store.Device) bool {
		if d.Platform != "" && platform != "" && d.Platform != platform {
			return false
		}
		if d.ClientType != "" && clientType != "" && d.ClientType != clientType {
			return false
		}
		return true
	}
	scopedID := id
	if platform != "" && clientType != "" {
		scopedID = platform + ":" + clientType + "|" + id
	}

	// 严格零弱指纹入库策略：weak: 仅在内存态参与匿名限流与拦截判定，绝不污染 db.Devices 设备表。
	if weak {
		return &store.Device{
			ID:         id,
			UA:         ua,
			OSType:     osType,
			Model:      model,
			IP:         ip,
			PublicIP:   pubIP,
			LanIP:      lanIP,
			Platform:   platform,
			ClientType: clientType,
			Status:     "pending",
			FirstSeen:  now,
			LastSeen:   now,
		}, true
	}

	var out *store.Device
	st.Write(func(db *store.DB) {
		idTakenByOtherScope := false
		for _, d := range db.Devices {
			if (d.ID == id || d.ID == scopedID) && sameScope(d) {
				d.ReqCount++
				d.LastSeen = now
				d.IP = ip
				if pubIP != "" {
					d.PublicIP = pubIP
				}
				if lanIP != "" {
					d.LanIP = lanIP
				}
				if platform != "" {
					d.Platform = platform
				}
				if clientType != "" {
					d.ClientType = clientType
				}
				if ua != "" {
					d.UA = ua
				}
				if osType != "" && (d.OSType == "" || d.OSType == "未知系统" || strings.HasPrefix(osType, "鸿蒙")) {
					d.OSType = osType
				}
				if model != "" && (d.Model == "" || (r != nil && strings.TrimSpace(r.Header.Get("X-Relay-Model")) != "")) {
					d.Model = model
				}
				if !weak && keyOK && db.AutoApprove && !db.EnforceDeviceAuth && d.Status == "pending" {
					d.Status = "ok"
				}
				cp := *d
				out = &cp
				return
			}
			if d.ID == id {
				idTakenByOtherScope = true
			}
		}
		storeID := id
		if idTakenByOtherScope && scopedID != id {
			storeID = scopedID
		}
		if !allowCreate {
			out = &store.Device{
				ID:         storeID,
				UA:         ua,
				OSType:     osType,
				Model:      model,
				IP:         ip,
				PublicIP:   pubIP,
				LanIP:      lanIP,
				Platform:   platform,
				ClientType: clientType,
				Status:     "pending",
				FirstSeen:  now,
				LastSeen:   now,
			}
			return
		}
		status := "pending"
		if db.AutoApprove && !db.EnforceDeviceAuth && !weak && (!db.RequireAPIKey || keyOK) {
			status = "ok"
		}
		d := &store.Device{
			ID:         storeID,
			UA:         ua,
			OSType:     osType,
			Model:      model,
			IP:         ip,
			PublicIP:   pubIP,
			LanIP:      lanIP,
			IPs:        []string{ip},
			Platform:   platform,
			ClientType: clientType,
			Status:     status,
			ReqCount:   1,
			FirstSeen:  now,
			LastSeen:   now,
		}
		db.Devices = append(db.Devices, d)
		cp := *d
		out = &cp
	})
	return out, weak
}

func IsBlacklisted(db *store.DB, dev *store.Device, ip string) bool {
	for _, bip := range db.BlacklistIPs {
		if bip == ip {
			return true
		}
	}
	if dev != nil {
		if dev.Status == "blocked" {
			return true
		}
		for _, bid := range db.BlacklistDevs {
			if bid == dev.ID {
				return true
			}
		}
	}
	return false
}

func ShouldGate(db *store.DB, r *http.Request, dev *store.Device) bool {
	if dev != nil && dev.Status == "ok" {
		return false
	}
	if db.GateBrowse {
		return hardGateRe.MatchString(r.URL.Path)
	}
	return true
}

func (m *Manager) Allow(key string, limit int, window time.Duration) bool {
	if limit <= 0 {
		return true
	}
	now := time.Now().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.buckets) > 4096 {
		for k, v := range m.buckets {
			if v == nil || now >= v.resetAt {
				delete(m.buckets, k)
			}
		}
	}
	b, ok := m.buckets[key]
	if !ok || now >= b.resetAt {
		m.buckets[key] = &rlBucket{count: 1, resetAt: now + window.Milliseconds()}
		return true
	}
	b.count++
	return b.count <= limit
}

// MaybeLogRequestDebug 在开启 RELAY_DEBUG_DEVID=1 时打印播放/弱指纹请求的键名线索（仅打印键名或设备ID脱敏片段，不泄露凭据）。
func MaybeLogRequestDebug(r *http.Request, body []byte, platform, clientType string, isPlay bool, devID string, weak bool) {
	if os.Getenv("RELAY_DEBUG_DEVID") != "1" || (!isPlay && !weak) || r == nil {
		return
	}
	var qKeys []string
	if r.URL != nil {
		for k, v := range r.URL.Query() {
			if len(v) > 0 && len(v[0]) > 0 {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "guid") || strings.Contains(lk, "qimei") ||
					strings.Contains(lk, "uid") || strings.Contains(lk, "did") || strings.Contains(lk, "dev") ||
					strings.Contains(lk, "oaid") || strings.Contains(lk, "mac") {
					qKeys = append(qKeys, k+"="+MaskDeviceID(":"+v[0]))
				} else {
					qKeys = append(qKeys, k)
				}
			}
		}
		sort.Strings(qKeys)
	}
	var hKeys []string
	for k, v := range r.Header {
		if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Authorization") {
			if strings.EqualFold(k, "Cookie") && len(v) > 0 {
				var ckNames []string
				for _, seg := range strings.Split(v[0], ";") {
					if name, _, ok := strings.Cut(strings.TrimSpace(seg), "="); ok && name != "" {
						ckNames = append(ckNames, name)
					}
				}
				sort.Strings(ckNames)
				hKeys = append(hKeys, "CookieKeys="+strings.Join(ckNames, ","))
			}
			continue
		}
		if len(v) > 0 {
			lk := strings.ToLower(k)
			if lk == "x-relay-device" {
				hKeys = append(hKeys, k+"="+v[0])
			} else if strings.Contains(lk, "dev") || strings.Contains(lk, "guid") || strings.Contains(lk, "qimei") ||
				strings.Contains(lk, "relay") {
				hKeys = append(hKeys, k+"="+MaskDeviceID(":"+v[0]))
			} else {
				hKeys = append(hKeys, k)
			}
		}
	}
	sort.Strings(hKeys)
	bodyInfo := "len=0"
	if len(body) > 0 {
		prefix := string(body)
		if strings.Contains(prefix, "=") && !strings.HasPrefix(strings.TrimSpace(prefix), "{") {
			if fq, err := url.ParseQuery(prefix); err == nil {
				var fKeys []string
				for fk, fv := range fq {
					lk := strings.ToLower(fk)
					if strings.Contains(lk, "guid") || strings.Contains(lk, "qimei") || strings.Contains(lk, "dev") || strings.Contains(lk, "uid") {
						v0 := ""
						if len(fv) > 0 {
							v0 = fv[0]
						}
						fKeys = append(fKeys, fk+"="+MaskDeviceID(":"+v0))
					} else {
						fKeys = append(fKeys, fk)
					}
				}
				sort.Strings(fKeys)
				bodyInfo = "form[" + strings.Join(fKeys, ",") + "]"
			}
		} else {
			if len(prefix) > 120 {
				prefix = prefix[:120]
			}
			bodyInfo = strings.ReplaceAll(strings.ReplaceAll(prefix, "\n", " "), "\r", "")
		}
	}
	path := ""
	if r.URL != nil {
		path = r.URL.Path
	}
	log.Printf("[DEVID-DBG] plat=%s ct=%s isPlay=%v dev=%s weak=%v path=%s ua=%q q=[%s] h=[%s] body=%q",
		platform, clientType, isPlay, devID, weak, path, r.Header.Get("User-Agent"),
		strings.Join(qKeys, ","), strings.Join(hKeys, ","), bodyInfo)
}

// NormalizeOSCategory 将展示型系统名 (osType) 与端别 (clientType) 归一化为访问控制使用的标准键：
// android / android_tv / harmony / harmony_tv / ios / pc。
func NormalizeOSCategory(osType, clientType string) string {
	low := strings.ToLower(strings.TrimSpace(osType))
	ct := strings.ToLower(strings.TrimSpace(clientType))
	if strings.Contains(low, "鸿蒙") || strings.Contains(low, "harmony") {
		if ct == "tv" || strings.Contains(low, "tv") {
			return "harmony_tv"
		}
		return "harmony"
	}
	if strings.Contains(low, "ios") || strings.Contains(low, "ipad") || strings.Contains(low, "tvos") {
		return "ios"
	}
	if strings.Contains(low, "android tv") || (ct == "tv" && (low == "" || strings.Contains(low, "android") || strings.Contains(low, "tv"))) {
		return "android_tv"
	}
	if strings.Contains(low, "android") {
		return "android"
	}
	if strings.Contains(low, "pc") || strings.Contains(low, "web") || strings.Contains(low, "mac") || strings.Contains(low, "win") || strings.Contains(low, "linux") {
		return "pc"
	}
	return ""
}
