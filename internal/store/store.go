package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Device struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	UA           string   `json:"ua,omitempty"`
	OSType       string   `json:"osType,omitempty"` // Android TV, Android, iOS, 鸿蒙 HarmonyOS, Web/PC
	Model        string   `json:"model,omitempty"`
	IP           string   `json:"ip,omitempty"`
	PublicIP     string   `json:"publicIp,omitempty"`
	LanIP        string   `json:"lanIp,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	Platform     string   `json:"platform,omitempty"`
	ClientType   string   `json:"clientType,omitempty"`
	Status       string   `json:"status"` // ok, pending, blocked
	OwnerUserID  string   `json:"ownerUserId,omitempty"`
	AuthorizedAt int64    `json:"authorizedAt,omitempty"`
	AccID        string   `json:"accId,omitempty"`
	ReqCount     int64    `json:"reqCount"`
	Blocked      int64    `json:"blocked"`
	RL           int64    `json:"rl"`
	FirstSeen    int64    `json:"firstSeen"`
	LastSeen     int64    `json:"lastSeen"`
	LastPlaySeen int64    `json:"lastPlaySeen,omitempty"`
	Note         string   `json:"note,omitempty"`
}

// User 表示多租户授权体系下的普通用户账号。
// Quotas 键格式为 "<platform>:<clientType>"（如 "txsp:tv"、"txsp:app"）：
//
//	0 或缺失 = 未开通
//	> 0      = 最多可绑定 N 台设备
//	-1       = 无限绑定额度
type User struct {
	ID        string         `json:"id"`
	Username  string         `json:"username"`
	PassHash  string         `json:"passHash"`
	Enabled   bool           `json:"enabled"`
	ExpiresAt int64          `json:"expiresAt,omitempty"` // 0 表示永不过期（毫秒时间戳）
	Note      string         `json:"note,omitempty"`
	Quotas    map[string]int `json:"quotas"`
	CreatedAt int64          `json:"createdAt"`
	UpdatedAt int64          `json:"updatedAt"`
}

type Account struct {
	ID          string            `json:"id"`
	Platform    string            `json:"platform"`              // txsp
	ClientScope string            `json:"clientScope"`           // both, tv, app
	Name        string            `json:"name"`
	UID         string            `json:"uid,omitempty"`
	Cookie        string            `json:"cookie,omitempty"`
	Tokens        map[string]string `json:"tokens,omitempty"`        // 扩展票据：uqm, loginv, refreshBody, v_vurefresh 等
	DeviceProfile map[string]string `json:"deviceProfile,omitempty"` // 账号绑定的固定设备指纹，防止多设备同号被风控
	VIP           bool              `json:"vip"`
	VIPLabel    string            `json:"vipLabel,omitempty"`
	Face        string            `json:"face,omitempty"`
	Valid       bool              `json:"valid"`
	Disabled    bool              `json:"disabled,omitempty"`
	FailCount   int               `json:"failCount"`
	LastCheck   int64             `json:"lastCheck"`
	LastRefresh int64             `json:"lastRefresh"`
	ExpiresAt   int64             `json:"expiresAt,omitempty"`
	CreatedAt   int64             `json:"createdAt"`
	UpdatedAt   int64             `json:"updatedAt"`
}

type DayStat struct {
	Req int64 `json:"req"`
	OK  int64 `json:"ok"`
}

type ProxyRegionConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
}

type DB struct {
	AdminPassHash     string                       `json:"adminPassHash"`
	RelayAPIKey       string                       `json:"relayApiKey"` // 所有中转接口与状态接口强制鉴权密钥
	RequireAPIKey     bool                         `json:"requireApiKey"`
	EnforceDeviceAuth bool                         `json:"enforceDeviceAuth"` // 公网多用户模式：取流时强制校验设备已授权（未授权软阻断不注 VIP）
	PendingMatchMode  string                       `json:"pendingMatchMode"`  // exact_ip (公网默认) | lan_subnet (局域网/24)
	PendingWindowMin  int                          `json:"pendingWindowMin"`  // 待授权设备可见时间窗口（分钟，默认 15）
	ShareMode         string                       `json:"shareMode"`         // off, stealth, full
	QualityMode       string                       `json:"qualityMode"`       // 4k, 1080, auto
	GateBrowse        bool                         `json:"gateBrowse"`
	AutoApprove       bool                         `json:"autoApprove"`
	AuthCode          string                       `json:"authCode"`
	CacheOn           bool                         `json:"cacheOn"`
	RLOn              bool                         `json:"rlOn"`
	RLIpPerMin        int                          `json:"rlIpPerMin"`
	RLDevPerMin       int                          `json:"rlDevPerMin"`
	RLAnonPerMin      int                          `json:"rlAnonPerMin"`
	RLAccPerHour      int                          `json:"rlAccPerHour"`
	LastOK            int64                        `json:"lastOk"`
	Proxies           map[string]ProxyRegionConfig `json:"proxies"`
	Accounts          []*Account                   `json:"accounts"`
	Users             []*User                      `json:"users"`
	Devices           []*Device                    `json:"devices"`
	BlacklistIPs      []string                     `json:"blacklistIps"`
	BlacklistDevs     []string                     `json:"blacklistDevs"`
	DisabledRoutes    map[string]bool              `json:"disabledRoutes,omitempty"` // 键 "<platform>:<app|tv>" -> true 表示禁用该平台端别
	DisabledOS        map[string]bool              `json:"disabledOs,omitempty"`     // 键 "android"|"android_tv"|"harmony"|"harmony_tv"|"ios"|"pc" -> true 表示全局禁用该系统
	Stats             map[string]*DayStat          `json:"stats"`
}

// IsRouteDisabled 判断指定的平台+端别 (如 "txsp:tv", "txsp:app") 是否已被管理员全局禁用。
func (db *DB) IsRouteDisabled(platform, clientType string) bool {
	if db == nil || len(db.DisabledRoutes) == 0 {
		return false
	}
	return db.DisabledRoutes[QuotaKey(platform, clientType)]
}

// IsOSDisabled 判断归一化后的操作系统分类 (android/android_tv/harmony/harmony_tv/ios/pc) 是否已被管理员全局禁用。
func (db *DB) IsOSDisabled(osCat string) bool {
	if db == nil || len(db.DisabledOS) == 0 || osCat == "" {
		return false
	}
	return db.DisabledOS[strings.ToLower(strings.TrimSpace(osCat))]
}

type Store struct {
	mu       sync.RWMutex
	path     string
	dir      string
	Data     *DB
	dirty    bool
	rrCursor map[string]int
}

func HashPass(p string) string {
	sum := sha256.Sum256([]byte("media_relay_salt:" + p))
	return hex.EncodeToString(sum[:])
}

func HashUserPass(username, p string) string {
	sum := sha256.Sum256([]byte("media_relay_user_v1:" + strings.ToLower(strings.TrimSpace(username)) + ":" + p))
	return hex.EncodeToString(sum[:])
}

func NewUserID() string {
	return "usr_" + randomHex(6)
}

func QuotaKey(platform, clientType string) string {
	p := strings.ToLower(strings.TrimSpace(platform))
	c := strings.ToLower(strings.TrimSpace(clientType))
	if c == "" {
		c = "app"
	}
	return p + ":" + c
}

func FindUserByID(db *DB, id string) *User {
	if db == nil || id == "" {
		return nil
	}
	for _, u := range db.Users {
		if u != nil && u.ID == id {
			return u
		}
	}
	return nil
}

func FindUserByUsername(db *DB, username string) *User {
	if db == nil {
		return nil
	}
	want := strings.ToLower(strings.TrimSpace(username))
	if want == "" {
		return nil
	}
	for _, u := range db.Users {
		if u != nil && strings.ToLower(strings.TrimSpace(u.Username)) == want {
			return u
		}
	}
	return nil
}

// CountUserBoundDevices 统计用户当前在指定平台+端别下已授权 (status == "ok") 的设备数量。
func CountUserBoundDevices(db *DB, userID, platform, clientType string) int {
	if db == nil || userID == "" {
		return 0
	}
	wantKey := QuotaKey(platform, clientType)
	cnt := 0
	for _, d := range db.Devices {
		if d == nil || d.Status != "ok" || d.OwnerUserID != userID {
			continue
		}
		if QuotaKey(d.Platform, d.ClientType) == wantKey {
			cnt++
		}
	}
	return cnt
}

// IsDeviceAuthorizedForPlay 校验设备在取流阶段是否具备有效 VIP 放行权限。
// 当配额为有限正整数 q > 0 时，若用户名下同平台+端别的 ok 设备总数因配额下调等原因超过 q，
// 严格按 (AuthorizedAt, ID) 升序仅放行最早绑定的前 q 台，杜绝缩减配额后仍超额放行。
func IsDeviceAuthorizedForPlay(db *DB, dev *Device, platform, clientType string, nowMs int64) bool {
	if db == nil || dev == nil || dev.Status != "ok" || strings.HasPrefix(dev.ID, "weak:") {
		return false
	}
	// 先从 db.Devices 核实当前实时记录（防止外部传入过期快照）
	var live *Device
	for _, d := range db.Devices {
		if d != nil && d.ID == dev.ID {
			live = d
			break
		}
	}
	if live != nil {
		dev = live
		if dev.Status != "ok" {
			return false
		}
	}
	// 无 OwnerUserID 表示管理员直接放行的白名单设备
	if dev.OwnerUserID == "" {
		return true
	}
	u := FindUserByID(db, dev.OwnerUserID)
	if u == nil || !u.Enabled {
		return false
	}
	if u.ExpiresAt > 0 && nowMs > u.ExpiresAt {
		return false
	}
	if u.Quotas == nil {
		return false
	}
	qk := QuotaKey(platform, clientType)
	q := u.Quotas[qk]
	if q == 0 {
		return false
	}
	if q < 0 {
		return true
	}
	var siblings []*Device
	for _, d := range db.Devices {
		if d != nil && d.Status == "ok" && d.OwnerUserID == u.ID && QuotaKey(d.Platform, d.ClientType) == qk {
			siblings = append(siblings, d)
		}
	}
	if len(siblings) <= q {
		return true
	}
	sort.Slice(siblings, func(i, j int) bool {
		if siblings[i].AuthorizedAt != siblings[j].AuthorizedAt {
			return siblings[i].AuthorizedAt < siblings[j].AuthorizedAt
		}
		return siblings[i].ID < siblings[j].ID
	})
	for i := 0; i < q && i < len(siblings); i++ {
		if siblings[i].ID == dev.ID {
			return true
		}
	}
	return false
}

// ReconcileUserQuotaDevices 在管理员修改用户配额后自动回收已关闭 (limit==0) 或超出新上限 (limit>0) 的设备为 pending，
// 优先保留最早绑定的设备，确保已绑设备数永远不突破最新配额上限。
func ReconcileUserQuotaDevices(db *DB, u *User) int {
	if db == nil || u == nil {
		return 0
	}
	grouped := make(map[string][]*Device)
	for _, d := range db.Devices {
		if d != nil && d.Status == "ok" && d.OwnerUserID == u.ID {
			qk := QuotaKey(d.Platform, d.ClientType)
			grouped[qk] = append(grouped[qk], d)
		}
	}
	reclaimed := 0
	for qk, list := range grouped {
		lim := 0
		if u.Quotas != nil {
			lim = u.Quotas[qk]
		}
		if lim < 0 || len(list) <= lim {
			continue
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].AuthorizedAt != list[j].AuthorizedAt {
				return list[i].AuthorizedAt < list[j].AuthorizedAt
			}
			return list[i].ID < list[j].ID
		})
		for i := lim; i < len(list); i++ {
			list[i].Status = "pending"
			list[i].OwnerUserID = ""
			list[i].AuthorizedAt = 0
			reclaimed++
		}
	}
	return reclaimed
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func New(dataPath string) (*Store, error) {
	dir := filepath.Dir(dataPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		path:     dataPath,
		dir:      dir,
		rrCursor: make(map[string]int),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func defaultDB() *DB {
	return &DB{
		RequireAPIKey:     true,
		EnforceDeviceAuth: false,
		PendingMatchMode:  "exact_ip",
		PendingWindowMin:  15,
		ShareMode:         "stealth",
		QualityMode:       "4k",
		GateBrowse:        false, // 严格模式：默认对所有请求进行鉴权，杜绝未授权白嫖非取流接口
		AutoApprove:       false,
		CacheOn:           true,
		RLOn:              true,
		RLIpPerMin:        240,
		RLDevPerMin:       180,
		RLAnonPerMin:      60,
		RLAccPerHour:      1200,
		Proxies: map[string]ProxyRegionConfig{
			"default": {},
			"cn":      {},
			"hk":      {},
			"tw":      {},
			"th":      {},
		},
		Accounts:      []*Account{},
		Users:         []*User{},
		Devices:       []*Device{},
		BlacklistIPs:   []string{},
		BlacklistDevs:  []string{},
		DisabledRoutes: map[string]bool{},
		DisabledOS:     map[string]bool{},
		Stats:          map[string]*DayStat{},
	}
}

// PurgeWeakDevices 清理设备表中历史上残留的 weak: 弱指纹与无效空条目，返回清理数量。
func PurgeWeakDevices(db *DB) int {
	if db == nil || len(db.Devices) == 0 {
		return 0
	}
	kept := make([]*Device, 0, len(db.Devices))
	removed := 0
	for _, d := range db.Devices {
		if d == nil || strings.TrimSpace(d.ID) == "" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(d.ID)), "weak:") {
			removed++
			continue
		}
		kept = append(kept, d)
	}
	if removed > 0 {
		db.Devices = kept
	}
	return removed
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	db := defaultDB()
	if raw, err := os.ReadFile(s.path); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, db)
	}
	if db.Proxies == nil {
		db.Proxies = defaultDB().Proxies
	}
	if db.Stats == nil {
		db.Stats = map[string]*DayStat{}
	}
	if db.Users == nil {
		db.Users = []*User{}
	}
	if db.DisabledRoutes == nil {
		db.DisabledRoutes = map[string]bool{}
	}
	if db.DisabledOS == nil {
		db.DisabledOS = map[string]bool{}
	}
	if db.PendingMatchMode == "" {
		db.PendingMatchMode = "exact_ip"
	}
	if db.PendingWindowMin <= 0 {
		db.PendingWindowMin = 15
	}
	if db.AdminPassHash == "" {
		initPass := randomHex(12)
		db.AdminPassHash = HashPass(initPass)
		passFile := filepath.Join(s.dir, "admin-password.txt")
		_ = os.WriteFile(passFile, []byte(initPass+"\n"), 0o600)
		log.Printf("[init] admin password: %s (also written to %s)", initPass, passFile)
	}
	if db.RelayAPIKey == "" {
		db.RelayAPIKey = "rk_" + randomHex(16)
		keyFile := filepath.Join(s.dir, "relay-api-key.txt")
		_ = os.WriteFile(keyFile, []byte(db.RelayAPIKey+"\n"), 0o600)
	}
	PurgeWeakDevices(db)
	s.Data = db
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.Data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = false
	return s.saveLocked()
}

func (s *Store) MarkDirty() {
	s.mu.Lock()
	s.dirty = true
	s.mu.Unlock()
}

func (s *Store) FlushIfDirty() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		_ = s.saveLocked()
		s.dirty = false
	}
}

func (s *Store) Read(fn func(db *DB)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.Data)
}

// SnapshotConfig 返回仅包含标量配置与深拷贝 Proxies/黑名单的只读快照，避免锁外共享可变切片/Map 引发 Data Race。
func (s *Store) SnapshotConfig() DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.Data == nil {
		return DB{}
	}
	d := *s.Data
	d.Accounts = nil
	d.Users = nil
	d.Devices = nil
	d.Stats = nil
	if s.Data.Proxies != nil {
		d.Proxies = make(map[string]ProxyRegionConfig, len(s.Data.Proxies))
		for k, v := range s.Data.Proxies {
			d.Proxies[k] = v
		}
	}
	if len(s.Data.BlacklistIPs) > 0 {
		d.BlacklistIPs = append([]string(nil), s.Data.BlacklistIPs...)
	}
	if len(s.Data.BlacklistDevs) > 0 {
		d.BlacklistDevs = append([]string(nil), s.Data.BlacklistDevs...)
	}
	if len(s.Data.DisabledRoutes) > 0 {
		d.DisabledRoutes = make(map[string]bool, len(s.Data.DisabledRoutes))
		for k, v := range s.Data.DisabledRoutes {
			if v {
				d.DisabledRoutes[k] = true
			}
		}
	} else {
		d.DisabledRoutes = nil
	}
	if len(s.Data.DisabledOS) > 0 {
		d.DisabledOS = make(map[string]bool, len(s.Data.DisabledOS))
		for k, v := range s.Data.DisabledOS {
			if v {
				d.DisabledOS[k] = true
			}
		}
	} else {
		d.DisabledOS = nil
	}
	return d
}

// CheckDeviceAuthorizedForPlay 持读锁线程安全地校验设备取流授权与配额状态。
func (s *Store) CheckDeviceAuthorizedForPlay(dev *Device, platform, clientType string, nowMs int64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return IsDeviceAuthorizedForPlay(s.Data, dev, platform, clientType, nowMs)
}

func (s *Store) Write(fn func(db *DB)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.Data)
	s.dirty = true
}

func (s *Store) TodayStat(incReq, incOK bool) {
	day := time.Now().Format("2006-01-02")
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.Data.Stats[day]
	if !ok {
		st = &DayStat{}
		s.Data.Stats[day] = st
	}
	if incReq {
		st.Req++
	}
	if incOK {
		st.OK++
		s.Data.LastOK = time.Now().UnixMilli()
	}
	s.dirty = true
}

func (s *Store) PickAccount(platform, clientType string, dev *Device) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()

	var exact, fallback []*Account
	for _, a := range s.Data.Accounts {
		if a == nil || !a.Valid || a.Disabled {
			continue
		}
		p := a.Platform
		if p == "" {
			p = "txsp"
		}
		if p != platform {
			continue
		}
		if a.Cookie == "" && len(a.Tokens) == 0 {
			continue
		}
		scope := a.ClientScope
		if scope == "" {
			scope = "both"
		}
		if scope == "both" || clientType == "" || scope == clientType {
			exact = append(exact, a)
		} else {
			// 允许跨端兜底复用（例如用 App/Web 普通 VIP 看云视听 TV）
			fallback = append(fallback, a)
		}
	}
	candidates := exact
	if len(candidates) == 0 {
		candidates = fallback
	}
	if len(candidates) == 0 {
		return nil
	}
	if dev != nil && dev.AccID != "" {
		for _, a := range candidates {
			if a.ID == dev.AccID {
				return cloneAccount(a)
			}
		}
	}
	idx := s.rrCursor[platform] % len(candidates)
	s.rrCursor[platform] = idx + 1
	return cloneAccount(candidates[idx])
}

func cloneAccount(a *Account) *Account {
	if a == nil {
		return nil
	}
	cp := *a
	if a.Tokens != nil {
		cp.Tokens = make(map[string]string, len(a.Tokens))
		for k, v := range a.Tokens {
			cp.Tokens[k] = v
		}
	}
	if a.DeviceProfile != nil {
		cp.DeviceProfile = make(map[string]string, len(a.DeviceProfile))
		for k, v := range a.DeviceProfile {
			cp.DeviceProfile[k] = v
		}
	}
	return &cp
}

// CloneAccount 深拷贝 Account 及其 Tokens / DeviceProfile map，避免跨 goroutine 并发读写 map。
func CloneAccount(acc *Account) *Account {
	return cloneAccount(acc)
}

func (s *Store) UpsertAccount(acc *Account) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UnixMilli()
	if acc.Platform == "" {
		acc.Platform = "txsp"
	}
	if acc.ClientScope == "" {
		acc.ClientScope = "both"
	}
	if acc.Tokens == nil {
		acc.Tokens = map[string]string{}
	}
	for _, cur := range s.Data.Accounts {
		matchUID := acc.UID != "" && cur.Platform == acc.Platform && cur.UID == acc.UID
		matchID := acc.ID != "" && cur.ID == acc.ID
		if matchUID || matchID {
			if acc.Name != "" {
				cur.Name = acc.Name
			}
			if acc.Cookie != "" {
				cur.Cookie = acc.Cookie
			}
			nextTokens := make(map[string]string, len(cur.Tokens)+len(acc.Tokens))
			for k, v := range cur.Tokens {
				nextTokens[k] = v
			}
			for k, v := range acc.Tokens {
				nextTokens[k] = v
			}
			cur.Tokens = nextTokens
			if len(acc.DeviceProfile) > 0 {
				nextProf := make(map[string]string, len(cur.DeviceProfile)+len(acc.DeviceProfile))
				for k, v := range cur.DeviceProfile {
					nextProf[k] = v
				}
				for k, v := range acc.DeviceProfile {
					if v != "" {
						nextProf[k] = v
					}
				}
				cur.DeviceProfile = nextProf
			}
			cur.VIP = acc.VIP
			if acc.VIPLabel != "" {
				cur.VIPLabel = acc.VIPLabel
			}
			cur.Valid = acc.Valid
			cur.FailCount = acc.FailCount
			cur.ClientScope = acc.ClientScope
			if acc.LastCheck > 0 {
				cur.LastCheck = acc.LastCheck
			}
			if acc.LastRefresh > 0 {
				cur.LastRefresh = acc.LastRefresh
			}
			if acc.ExpiresAt > 0 {
				cur.ExpiresAt = acc.ExpiresAt
			}
			cur.UpdatedAt = now
			s.dirty = true
			return cur
		}
	}
	if acc.ID == "" {
		acc.ID = acc.Platform + "_" + randomHex(4)
	}
	acc.CreatedAt = now
	acc.UpdatedAt = now
	s.Data.Accounts = append(s.Data.Accounts, CloneAccount(acc))
	s.dirty = true
	return acc
}
