package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type ViewSnapshot struct {
	Rows        []Row              `json:"rows"`
	Connected   bool               `json:"connected"`
	Configured  bool               `json:"configured"`
	Endpoint    string             `json:"endpoint"`
	Version     string             `json:"version"`
	Error       string             `json:"error"`
	Native      NativeStatus       `json:"native"`
	Capture     CaptureStatus      `json:"capture"`
	Inventory   EgressInventory    `json:"inventory"`
	Updated     time.Time          `json:"updated"`
	LastSuccess time.Time          `json:"lastSuccess"`
	Demo        bool               `json:"demo"`
	ProxyNames  []string           `json:"proxyNames"`
	Controllers []ControllerStatus `json:"controllers"`
	Discovery   DiscoveryStatus    `json:"discovery"`
}

type Monitor struct {
	mu                 sync.RWMutex
	pollMu             sync.Mutex
	controllers        map[string]*controllerRuntime
	controllerStatuses map[string]ControllerStatus
	discover           func([]Socket) []ControllerCandidate
	scanMu             sync.Mutex
	discoveryChecked   time.Time
	engine             *Engine
	view               ViewSnapshot
	demo               bool
	started            time.Time
	collector          PacketCollector
	collectNative      func() ([]Socket, NativeStatus)
	collectorOnce      sync.Once
	controlPort        uint16
	inventoryChecked   time.Time
}

func (m *Monitor) SetControlPort(port uint16) {
	m.controlPort = port
}

func NewMonitor(demo bool) *Monitor {
	return &Monitor{engine: NewEngine(), demo: demo, started: time.Now(), collector: newPacketCollector(), collectNative: nativeCollect, controllers: map[string]*controllerRuntime{}, controllerStatuses: map[string]ControllerStatus{}, discover: discoverControllerCandidates, view: ViewSnapshot{Demo: demo, Rows: []Row{}, Controllers: []ControllerStatus{}, Discovery: DiscoveryStatus{State: "idle", Message: "等待自动发现本机代理数据源"}, Capture: CaptureStatus{State: "starting", Interfaces: []string{}}, Inventory: EgressInventory{Interfaces: []EgressInterface{}, DefaultRoutes: []EgressDefaultRoute{}, SystemProxies: []EgressSystemProxy{}, LocalServices: []EgressLocalService{}}, Error: ""}}
}

func (m *Monitor) Start(ctx context.Context) {
	if m.demo {
		return
	}
	m.collectorOnce.Do(func() {
		status := m.collector.Start(ctx)
		m.mu.Lock()
		m.view.Capture = status
		m.mu.Unlock()
		go m.scanControllers(ctx)
	})
}

func (m *Monitor) Connect(ctx context.Context, endpoint, secret string) error {
	if m.demo {
		return errors.New("演示模式使用模拟数据；请退出并正常启动以连接本机 Clash")
	}
	c, err := NewClashClient(endpoint, secret)
	if err != nil {
		return err
	}
	_, _, version, err := c.Fetch(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	for endpoint, controller := range m.controllers {
		if controller.manual && endpoint != c.endpoint {
			delete(m.controllers, endpoint)
			delete(m.controllerStatuses, endpoint)
		}
	}
	m.controllers[c.endpoint] = &controllerRuntime{client: c, engine: NewEngine(), source: "手动连接", manual: true}
	m.controllerStatuses[c.endpoint] = ControllerStatus{Endpoint: c.endpoint, Source: "手动连接", State: "connected", Version: version, Message: "已连接"}
	for id, row := range m.engine.rows {
		if row.Source == "clash" {
			delete(m.engine.rows, id)
		}
	}
	m.mu.Unlock()
	m.poll()
	return nil
}

func proxyNames(proxies map[string]ProxyInfo) []string {
	names := make([]string, 0, len(proxies))
	for name := range proxies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (m *Monitor) poll() {
	m.pollMu.Lock()
	defer m.pollMu.Unlock()
	m.mu.RLock()
	demo := m.demo
	controllers := make([]*controllerRuntime, 0, len(m.controllers))
	for _, controller := range m.controllers {
		controllers = append(controllers, controller)
	}
	inventory := m.view.Inventory
	inventoryChecked := m.inventoryChecked
	m.mu.RUnlock()
	var sockets []Socket
	var native NativeStatus
	var capture CaptureStatus
	if demo {
		snap, proxies, demoSockets := demoData(time.Since(m.started), m.started)
		sockets = demoSockets
		native = NativeStatus{Supported: true, State: "complete", Message: "演示：Windows 进程关联与连接表", Count: len(sockets)}
		capture = CaptureStatus{Supported: true, State: "complete", Message: "演示数据仅由 --demo 显式启用", Interfaces: []string{}, Packets: int64(len(sockets))}
		m.mu.Lock()
		m.view.Rows = m.engine.Update(time.Now(), snap, proxies, sockets, true)
		m.view.Demo, m.view.Connected = true, true
		m.view.Capture, m.view.Native, m.view.Updated = capture, native, time.Now()
		m.mu.Unlock()
		return
	} else {
		sockets, native = m.collectNative()
		if time.Since(inventoryChecked) >= 5*time.Second {
			inventory = nativeEgressInventory(sockets)
			inventoryChecked = time.Now()
		}
		annotateNativeConnections(sockets, inventory)
		flows, captureStatus := m.collector.Snapshot()
		capture = captureStatus
		sockets = mergePacketFlows(sockets, flows, nativeProcessInfo)
		sockets = excludeMonitorTraffic(sockets, uint32(os.Getpid()), m.controlPort)
	}
	results := fetchControllers(controllers)
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, names, connected := m.applyControllerResults(now, results, sockets)
	m.view.Rows = rows
	m.view.Connected = connected > 0
	m.view.Configured = len(m.controllers) > 0
	m.view.Demo = demo
	m.view.Native = native
	m.view.Capture = capture
	m.view.Inventory = inventory
	m.inventoryChecked = inventoryChecked
	m.view.Updated = now
	m.view.Controllers = m.controllerStatusList()
	m.view.ProxyNames = names
	m.view.Error = ""
	if connected > 0 {
		m.view.LastSuccess = now
	}
}

func (m *Monitor) Run(ctx context.Context) {
	m.Start(ctx)
	defer m.collector.Stop()
	m.poll()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m.mu.RLock()
			checked := m.discoveryChecked
			m.mu.RUnlock()
			if !m.demo && time.Since(checked) >= 20*time.Second {
				go m.scanControllers(ctx)
			}
			m.poll()
		}
	}
}
func (m *Monitor) Snapshot() ViewSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := m.view
	v.Rows = append([]Row{}, v.Rows...)
	return v
}

func NewHandler(m *Monitor, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-ClashLens-Token")), []byte(token)) != 1 {
			jsonError(w, 401, "会话失效，请重新启动 ClashLens 桌面应用")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) || (u.Scheme != "http" && u.Scheme != "https") {
				jsonError(w, 403, "拒绝其他网页的请求")
				return
			}
		}
		switch r.URL.Path {
		case "/api/snapshot":
			if r.Method != http.MethodGet {
				jsonError(w, 405, "method not allowed")
				return
			}
			json.NewEncoder(w).Encode(m.Snapshot())
		case "/api/connect":
			if r.Method != http.MethodPost {
				jsonError(w, 405, "method not allowed")
				return
			}
			var req struct {
				Endpoint string `json:"endpoint"`
				Secret   string `json:"secret"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req) != nil {
				jsonError(w, 400, "配置格式无效")
				return
			}
			if err := m.Connect(r.Context(), req.Endpoint, req.Secret); err != nil {
				jsonError(w, 400, err.Error())
				return
			}
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		case "/api/rescan":
			if r.Method != http.MethodPost {
				jsonError(w, 405, "method not allowed")
				return
			}
			if !m.demo {
				go m.scanControllers(context.Background())
			}
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		default:
			jsonError(w, 404, "not found")
		}
	})
}

func jsonError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
