package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type ControllerStatus struct {
	Endpoint    string `json:"endpoint"`
	Source      string `json:"source"`
	State       string `json:"state"`
	Message     string `json:"message"`
	Version     string `json:"version"`
	Connections int    `json:"connections"`
}

type DiscoveryStatus struct {
	State     string    `json:"state"`
	Message   string    `json:"message"`
	CheckedAt time.Time `json:"checkedAt"`
}

type controllerRuntime struct {
	client *ClashClient
	engine *Engine
	source string
	manual bool
}

type controllerResult struct {
	controller *controllerRuntime
	snapshot   *ClashSnapshot
	proxies    map[string]ProxyInfo
	version    string
	err        error
}

func (c *ClashClient) probe(ctx context.Context) error {
	var version struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/version", &version); err != nil {
		return err
	}
	if strings.TrimSpace(version.Version) == "" {
		return errors.New("本机服务不是可识别的 Clash / Mihomo 控制器")
	}
	return nil
}

func (m *Monitor) scanControllers(ctx context.Context) {
	if m.demo || !m.scanMu.TryLock() {
		return
	}
	defer m.scanMu.Unlock()
	m.mu.Lock()
	m.discoveryChecked = time.Now()
	m.view.Discovery = DiscoveryStatus{State: "scanning", Message: "正在发现本机代理控制器和认证配置", CheckedAt: m.discoveryChecked}
	m.mu.Unlock()
	sockets, _ := nativeCollect()
	candidates := m.discover(sockets)
	if len(candidates) > 32 {
		candidates = candidates[:32]
	}
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 4)
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			break
		}
		m.mu.RLock()
		existing := m.controllers[candidate.Endpoint]
		m.mu.RUnlock()
		if existing != nil && (existing.manual || candidate.Secret == "" || existing.client.secret == candidate.Secret) {
			continue
		}
		wg.Add(1)
		go func(candidate ControllerCandidate) {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-semaphore }()
			client, err := NewClashClient(candidate.Endpoint, candidate.Secret)
			if err != nil {
				return
			}
			probeCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			defer cancel()
			err = client.probe(probeCtx)
			var version string
			if err == nil {
				_, _, version, err = client.Fetch(probeCtx)
			}
			status := ControllerStatus{Endpoint: client.endpoint, Source: candidate.Source, State: "unavailable", Message: "控制器暂不可用"}
			if err == nil {
				status.State, status.Message, status.Version = "connected", "已自动接入节点与规则", version
			} else if strings.Contains(err.Error(), "认证失败") {
				status.State, status.Message = "auth-required", "发现控制器，但未取得有效 API 密钥；可在数据源中补充"
			} else {
				status.Message = err.Error()
			}
			// A core also listens for proxy and DNS traffic. Only verified APIs
			// or authentication challenges establish a controller on such ports.
			// Configured addresses retain failures so the user can repair them.
			guessed := candidate.Source == "default-port" || strings.HasPrefix(candidate.Source, "listener:")
			if err != nil && guessed && status.State != "auth-required" {
				m.mu.Lock()
				if m.controllers[client.endpoint] == nil {
					delete(m.controllerStatuses, client.endpoint)
				}
				m.mu.Unlock()
				return
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if previous := m.controllers[client.endpoint]; previous != nil && (previous.manual || status.State != "connected") {
				return
			}
			m.controllerStatuses[client.endpoint] = status
			if err == nil && len(m.controllers) < 16 {
				if previous := m.controllers[client.endpoint]; previous != nil {
					m.controllers[client.endpoint] = &controllerRuntime{client: client, engine: previous.engine, source: candidate.Source}
				} else {
					m.controllers[client.endpoint] = &controllerRuntime{client: client, engine: NewEngine(), source: candidate.Source}
				}
			}
		}(candidate)
	}
	wg.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	message := "未发现可读取节点的本机控制器；系统连接仍正常显示"
	state := "empty"
	if len(m.controllers) > 0 {
		state, message = "complete", fmt.Sprintf("已接入 %d 个本机代理数据源", len(m.controllers))
	}
	for _, status := range m.controllerStatuses {
		if status.State == "auth-required" {
			message += "；有控制器需要 API 密钥"
			break
		}
	}
	m.view.Discovery = DiscoveryStatus{State: state, Message: message, CheckedAt: time.Now()}
	m.view.Controllers = m.controllerStatusList()
}

func fetchControllers(controllers []*controllerRuntime) []controllerResult {
	results := make([]controllerResult, len(controllers))
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 8)
	for i, controller := range controllers {
		wg.Add(1)
		go func(i int, controller *controllerRuntime) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			snapshot, proxies, version, err := controller.client.Fetch(ctx)
			results[i] = controllerResult{controller: controller, snapshot: snapshot, proxies: proxies, version: version, err: err}
		}(i, controller)
	}
	wg.Wait()
	return results
}

// Called with m.mu held; every controller owns an independent engine/history.
func (m *Monitor) applyControllerResults(now time.Time, results []controllerResult, sockets []Socket) ([]Row, []string, int) {
	rows := make([]Row, 0)
	names := map[string]bool{}
	related := map[string][]string{}
	corePIDs := map[uint32]bool{}
	connected := 0
	m.view.Endpoint, m.view.Version = "", ""
	sort.Slice(results, func(i, j int) bool {
		return results[i].controller.client.endpoint < results[j].controller.client.endpoint
	})
	for _, result := range results {
		controller := result.controller
		endpoint := controller.client.endpoint
		if m.controllers[endpoint] != controller {
			continue
		}
		healthy := result.err == nil
		status := ControllerStatus{Endpoint: endpoint, Source: controller.source, Version: result.version, State: "connected", Message: "已接入节点与规则"}
		// An observed controller listener still identifies its real process
		// while a request times out; it does not establish any proxy nodes.
		for pid := range proxyCorePIDs(endpoint, sockets) {
			corePIDs[pid] = true
		}
		if healthy {
			connected++
			if m.view.Endpoint == "" {
				m.view.Endpoint, m.view.Version = endpoint, result.version
			}
			for name := range result.proxies {
				names[name] = true
			}
		} else {
			status.State, status.Message = "unavailable", result.err.Error()
		}
		prefix := "clash:" + base64.RawURLEncoding.EncodeToString([]byte(endpoint)) + ":"
		for _, row := range controller.engine.UpdateController(now, result.snapshot, result.proxies, sockets, healthy) {
			if row.Source != "clash" {
				continue
			}
			row.ID = prefix + strings.TrimPrefix(row.ID, "clash:")
			row.Controller = endpoint
			rows = append(rows, row)
			if row.Active && !row.Stale {
				status.Connections++
				for id := range relatedSocketIDs(row, sockets) {
					related[id] = append(related[id], row.ID)
				}
			}
		}
		m.controllerStatuses[endpoint] = status
	}
	for _, row := range m.engine.Update(now, nil, nil, sockets, false) {
		if len(related[row.ID]) > 0 {
			ids := map[string]bool{}
			for _, id := range row.RelatedConnectionIDs {
				ids[id] = true
			}
			for _, id := range related[row.ID] {
				ids[id] = true
			}
			row.RelatedConnectionIDs = make([]string, 0, len(ids))
			for id := range ids {
				row.RelatedConnectionIDs = append(row.RelatedConnectionIDs, id)
			}
			sort.Strings(row.RelatedConnectionIDs)
		}
		if len(row.RelatedConnectionIDs) > 0 {
			row.TransportRole = "controller-transport"
		} else if row.Active && corePIDs[row.PID] && isMihomoCoreProcess(row.App) {
			row.TransportRole = "proxy-core"
		}
		// Persist established evidence with this exact retained socket lifetime.
		// A timeout or completed logical request cannot turn its transport into
		// an independent visit; new creation timestamps/flow epochs get new IDs.
		m.engine.rows[row.ID] = row
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Active != rows[j].Active {
			return rows[i].Active
		}
		if !rows[i].FirstSeen.Equal(rows[j].FirstSeen) {
			return rows[i].FirstSeen.After(rows[j].FirstSeen)
		}
		return rows[i].ID < rows[j].ID
	})
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	sort.Strings(list)
	return rows, list, connected
}

func (m *Monitor) controllerStatusList() []ControllerStatus {
	statuses := make([]ControllerStatus, 0, len(m.controllerStatuses))
	for _, status := range m.controllerStatuses {
		statuses = append(statuses, status)
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Endpoint < statuses[j].Endpoint })
	return statuses
}
