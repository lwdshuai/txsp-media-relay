package metrics

import (
	"sort"
	"sync"
	"time"
)

type Metrics struct {
	mu        sync.Mutex
	StartTime int64
	Latencies []int64
	TotalOK   int64
	TotalFail int64
	CacheHit  int64
	CacheMiss int64
	RLTotal   int64
	RLIp      int64
	RLDev     int64
	RLAnon    int64
	RLAcc     int64
	K4Now     int64
	Degrade   int64
	DegradeAt int64
}

func New() *Metrics {
	return &Metrics{
		StartTime: time.Now().UnixMilli(),
		Latencies: make([]int64, 0, 400),
	}
}

func (m *Metrics) RecordLatency(ms int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.Latencies) >= 400 {
		copy(m.Latencies, m.Latencies[1:])
		m.Latencies[len(m.Latencies)-1] = ms
	} else {
		m.Latencies = append(m.Latencies, ms)
	}
}

func (m *Metrics) RecordResult(ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ok {
		m.TotalOK++
	} else {
		m.TotalFail++
	}
}

func (m *Metrics) IncCache(hit bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if hit {
		m.CacheHit++
	} else {
		m.CacheMiss++
	}
}

func (m *Metrics) IncRL(kind string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.RLTotal++
	switch kind {
	case "ip":
		m.RLIp++
	case "dev":
		m.RLDev++
	case "anon":
		m.RLAnon++
	case "acc":
		m.RLAcc++
	}
}

func (m *Metrics) Enter4K() {
	m.mu.Lock()
	m.K4Now++
	m.mu.Unlock()
}

func (m *Metrics) Leave4K() {
	m.mu.Lock()
	if m.K4Now > 0 {
		m.K4Now--
	}
	m.mu.Unlock()
}

func (m *Metrics) IncDegrade() {
	m.mu.Lock()
	m.Degrade++
	m.DegradeAt = time.Now().UnixMilli()
	m.mu.Unlock()
}

func (m *Metrics) Snapshot() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()

	var p50, p95, avg int64
	if len(m.Latencies) > 0 {
		cp := append([]int64(nil), m.Latencies...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		p50 = cp[len(cp)/2]
		idx95 := int(float64(len(cp)-1) * 0.95)
		p95 = cp[idx95]
		var sum int64
		for _, v := range cp {
			sum += v
		}
		avg = sum / int64(len(cp))
	}

	return map[string]any{
		"uptimeSec": (time.Now().UnixMilli() - m.StartTime) / 1000,
		"totalOk":   m.TotalOK,
		"totalFail": m.TotalFail,
		"cacheHit":  m.CacheHit,
		"cacheMiss": m.CacheMiss,
		"rl": map[string]int64{
			"total": m.RLTotal,
			"ip":    m.RLIp,
			"dev":   m.RLDev,
			"anon":  m.RLAnon,
			"acc":   m.RLAcc,
		},
		"k4Now":     m.K4Now,
		"degrade":   m.Degrade,
		"degradeAt": m.DegradeAt,
		"latencyMs": map[string]int64{
			"avg": avg,
			"p50": p50,
			"p95": p95,
		},
	}
}
