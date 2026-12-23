package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"media-relay-go/internal/store"
)

type Manager struct {
	mu      sync.Mutex
	clients map[string]*http.Client
}

func NewManager() *Manager {
	return &Manager{clients: make(map[string]*http.Client)}
}

func RedactProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil {
		u.User = url.UserPassword("***", "***")
	}
	return u.String()
}

func PickRegion(rawURL string) string {
	low := strings.ToLower(rawURL)
	switch {
	case strings.Contains(low, "area=hk") || strings.Contains(low, "region=hk"):
		return "hk"
	case strings.Contains(low, "area=tw") || strings.Contains(low, "region=tw"):
		return "tw"
	case strings.Contains(low, "area=th") || strings.Contains(low, "region=th"):
		return "th"
	case strings.Contains(low, "area=cn") || strings.Contains(low, "region=cn"):
		return "cn"
	default:
		return "default"
	}
}

func (m *Manager) ClientFor(db *store.DB, area string) (*http.Client, string) {
	proxyURL := ""
	if db != nil && db.Proxies != nil {
		if cfg, ok := db.Proxies[area]; ok && cfg.Enabled && cfg.URL != "" {
			proxyURL = cfg.URL
		} else if cfg, ok := db.Proxies["default"]; ok && cfg.Enabled && cfg.URL != "" {
			proxyURL = cfg.URL
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[proxyURL]; ok {
		return c, proxyURL
	}

	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}

	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			switch strings.ToLower(u.Scheme) {
			case "http", "https":
				tr.Proxy = http.ProxyURL(u)
			case "socks5", "socks5h":
				tr.DialContext = socks5Dialer(u)
			}
		}
	}

	c := &http.Client{
		Transport: tr,
		Timeout:   25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	m.clients[proxyURL] = c
	return c, proxyURL
}

func socks5Dialer(proxyURL *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	var user, pass string
	if proxyURL.User != nil {
		user = proxyURL.User.Username()
		pass, _ = proxyURL.User.Password()
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
		success := false
		defer func() {
			if !success {
				_ = conn.Close()
			}
		}()

		if user != "" || pass != "" {
			_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
		} else {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		}
		var methodResp [2]byte
		if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
			return nil, err
		}
		if methodResp[0] != 0x05 {
			return nil, errors.New("invalid socks5 version")
		}
		if methodResp[1] == 0x02 {
			auth := make([]byte, 0, 3+len(user)+len(pass))
			auth = append(auth, 0x01, byte(len(user)))
			auth = append(auth, user...)
			auth = append(auth, byte(len(pass)))
			auth = append(auth, pass...)
			if _, err := conn.Write(auth); err != nil {
				return nil, err
			}
			var authResp [2]byte
			if _, err := io.ReadFull(conn, authResp[:]); err != nil {
				return nil, err
			}
			if authResp[1] != 0x00 {
				return nil, errors.New("socks5 auth failed")
			}
		} else if methodResp[1] != 0x00 {
			return nil, fmt.Errorf("socks5 unsupported auth method: %d", methodResp[1])
		}

		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, err
		}
		req := make([]byte, 0, 7+len(host))
		req = append(req, 0x05, 0x01, 0x00)
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				req = append(req, 0x01)
				req = append(req, ip4...)
			} else {
				req = append(req, 0x04)
				req = append(req, ip.To16()...)
			}
		} else {
			req = append(req, 0x03, byte(len(host)))
			req = append(req, host...)
		}
		var pbuf [2]byte
		binary.BigEndian.PutUint16(pbuf[:], uint16(port))
		req = append(req, pbuf[:]...)
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		if hdr[1] != 0x00 {
			return nil, fmt.Errorf("socks5 connect error: %d", hdr[1])
		}
		var discardLen int
		switch hdr[3] {
		case 0x01:
			discardLen = 4 + 2
		case 0x04:
			discardLen = 16 + 2
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				return nil, err
			}
			discardLen = int(l[0]) + 2
		}
		if discardLen > 0 {
			_, _ = io.ReadFull(conn, make([]byte, discardLen))
		}
		success = true
		return conn, nil
	}
}
