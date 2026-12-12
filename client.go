package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type ClashClient struct {
	endpoint string
	secret   string
	http     *http.Client
	mu       sync.Mutex
	proxies  map[string]ProxyInfo
	version  string
	checked  time.Time
}

func NewClashClient(endpoint, secret string) (*ClashClient, error) {
	endpoint = strings.TrimSpace(endpoint)
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("请输入本机控制器地址，例如 http://127.0.0.1:9097")
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && !isLoopback(host) {
		return nil, errors.New("控制器地址只允许本机回环地址（127.0.0.1、localhost、::1）")
	}
	u.Path = ""
	u.RawPath = ""
	return &ClashClient{endpoint: strings.TrimSuffix(u.String(), "/"), secret: strings.TrimSpace(secret), http: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *ClashClient) get(ctx context.Context, path string, out any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+path, nil)
	if err != nil {
		return errors.New("控制器地址无效")
	}
	if c.secret != "" {
		r.Header.Set("Authorization", "Bearer "+c.secret)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return errors.New("无法连接 Clash 控制器，请检查监听地址、端口及 Clash 是否运行")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == 401 || res.StatusCode == 403 {
			return fmt.Errorf("控制器认证失败（HTTP %d），请核对 API 访问密钥", res.StatusCode)
		}
		return fmt.Errorf("Clash 控制器返回 HTTP %d；请核对是否填写了控制端口", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 16*1024*1024+1))
	if err != nil || len(b) > 16*1024*1024 {
		return errors.New("控制器响应过大或读取失败")
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("控制器返回的不是有效 Mihomo JSON 数据，请勿填写浏览器代理端口")
	}
	return nil
}

func (c *ClashClient) Fetch(ctx context.Context) (*ClashSnapshot, map[string]ProxyInfo, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var snap ClashSnapshot
	if err := c.get(ctx, "/connections", &snap); err != nil {
		return nil, nil, "", err
	}
	if c.proxies == nil || time.Since(c.checked) > 30*time.Second {
		var p struct {
			Proxies map[string]ProxyInfo `json:"proxies"`
		}
		if err := c.get(ctx, "/proxies", &p); err != nil {
			return nil, nil, "", err
		}
		if p.Proxies == nil {
			return nil, nil, "", errors.New("地址没有提供 Mihomo 节点接口")
		}
		c.proxies = p.Proxies
		c.checked = time.Now()
	}
	if c.version == "" {
		var v struct {
			Version string `json:"version"`
		}
		if err := c.get(ctx, "/version", &v); err == nil {
			c.version = v.Version
		}
	}
	return &snap, c.proxies, c.version, nil
}
