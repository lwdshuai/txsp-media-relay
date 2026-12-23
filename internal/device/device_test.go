package device

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"media-relay-go/internal/store"
)

func TestExtractDeviceIDStrongAcrossPlatforms(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		headers map[string]string
		body    string
		wantID  string
	}{
		{
			name:    "harmony x-relay-device lowercase normalized",
			url:     "http://relay.local/getvinfo",
			headers: map[string]string{"X-Relay-Device": "HM_EC6151E3E8DA81D7C88B32D41BC21E83"},
			wantID:  "x-relay-device:hm_ec6151e3e8da81d7c88b32d41bc21e83",
		},
		{
			name:    "txsp vdevice_guid cookie",
			url:     "http://relay.local/getvinfo",
			headers: map[string]string{"Cookie": "vdevice_guid=A1B2C3D4E5F60718293A4B5C6D7E8F90"},
			wantID:  "guid:a1b2c3d4e5f60718293a4b5c6d7e8f90",
		},
		{
			name:   "txsp qimei36 json body",
			url:    "http://relay.local/proxyhttp",
			body:   `{"comm":{"qimei36":"1F710363BDF86912EE26F5E910001551AC0C"}}`,
			wantID: "qimei36:1f710363bdf86912ee26f5e910001551ac0c",
		},
		{
			name:    "txsp vdevice_qimei36 cookie",
			url:     "http://relay.local/getvinfo",
			headers: map[string]string{"Cookie": "vdevice_qimei36=11223344556677889900AABBCCDDEEFF1122"},
			wantID:  "qimei36:11223344556677889900aabbccddeeff1122",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body))
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			got, weak := ExtractDeviceIDWithBody(req, []byte(tc.body))
			if weak {
				t.Fatalf("expected strong device id, got weak=%v id=%q", weak, got)
			}
			if got != tc.wantID {
				t.Fatalf("got %q, want %q", got, tc.wantID)
			}
		})
	}
}

func TestTouchNeverPersistsWeakAndPurgesLegacy(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	// 注入历史遗留 weak: 设备后测试 PurgeWeakDevices
	st.Write(func(db *store.DB) {
		db.Devices = append(db.Devices,
			&store.Device{ID: "weak:deadbeef00001111", Platform: "txsp", ClientType: "app", Status: "pending"},
			&store.Device{ID: "x-relay-device:hm_0123456789abcdef0123456789abcdef", Platform: "txsp", ClientType: "app", Status: "ok"},
		)
	})
	var purged int
	st.Write(func(db *store.DB) {
		purged = store.PurgeWeakDevices(db)
	})
	if purged != 1 {
		t.Fatalf("expected 1 legacy weak device purged, got %d", purged)
	}

	mgr := NewManager()
	// 1. 无强指纹的裸请求，即使 allowCreate=true 也绝不写入 db.Devices
	weakReq := httptest.NewRequest(http.MethodGet, "http://relay.local/dash", nil)
	weakReq.RemoteAddr = "192.168.5.99:12345"
	weakReq.Header.Set("User-Agent", "okhttp/4.9.1")
	dev, weak := mgr.TouchWithOptions(st, weakReq, nil, "txsp", "app", true, true)
	if !weak || dev == nil || !strings.HasPrefix(dev.ID, "weak:") {
		t.Fatalf("expected transient weak device, got dev=%+v weak=%v", dev, weak)
	}
	st.Read(func(db *store.DB) {
		if len(db.Devices) != 1 {
			t.Fatalf("db.Devices must not persist weak devices, got len=%d", len(db.Devices))
		}
	})

	// 2. 带 X-Relay-Device / X-Relay-OS / X-Relay-Model 的鸿蒙请求准确记录系统与型号
	hmReq := httptest.NewRequest(http.MethodGet, "http://relay.local/ups/get.json", nil)
	hmReq.RemoteAddr = "192.168.5.92:54321"
	hmReq.Header.Set("User-Agent", "libcurl-agent/1.0")
	hmReq.Header.Set("X-Relay-Device", "hm_0123456789abcdef0123456789abcdef")
	hmReq.Header.Set("X-Relay-OS", "HarmonyOS")
	hmReq.Header.Set("X-Relay-Model", "BRE-AL80")
	hmDev, hmWeak := mgr.TouchWithOptions(st, hmReq, nil, "txsp", "app", true, true)
	if hmWeak || hmDev == nil {
		t.Fatalf("expected strong harmony device, got weak=%v", hmWeak)
	}
	if hmDev.OSType != "鸿蒙 HarmonyOS" || hmDev.Model != "BRE-AL80" {
		t.Fatalf("expected 鸿蒙 HarmonyOS / BRE-AL80, got os=%q model=%q", hmDev.OSType, hmDev.Model)
	}
}
