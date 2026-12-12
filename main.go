package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"
)

const appVersion = "1.3.1"

func main() {
	demo := flag.Bool("demo", false, "展示模拟数据（不会连接 Clash）")
	desktop := flag.Bool("desktop", false, "以桌面应用后端模式运行并输出本地会话")
	listen := flag.String("listen", "", "仅本机监听地址；默认端口 17891，桌面模式使用随机端口")
	version := flag.Bool("version", false, "显示版本")
	flag.Parse()
	if *version {
		fmt.Println("ClashLens", appVersion)
		return
	}
	if *listen == "" {
		if *desktop {
			*listen = "127.0.0.1:0"
		} else {
			*listen = "127.0.0.1:17891"
		}
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !isLoopback(host) {
		fmt.Fprintln(os.Stderr, "监控核心只允许监听本机回环地址")
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		fmt.Fprintln(os.Stderr, "无法创建本机会话")
		os.Exit(1)
	}
	token := hex.EncodeToString(buf)
	m := NewMonitor(*demo)
	if tcpAddress, ok := ln.Addr().(*net.TCPAddr); ok {
		m.SetControlPort(uint16(tcpAddress.Port))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	m.Start(ctx)
	m.poll()
	go m.Run(ctx)
	server := &http.Server{Handler: NewHandler(m, token), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	endpoint := "http://" + ln.Addr().String()
	if *desktop {
		line, err := desktopHandshake(endpoint, token)
		if err != nil {
			fmt.Fprintln(os.Stderr, "无法初始化桌面会话")
			os.Exit(1)
		}
		fmt.Println(string(line))
	} else {
		fmt.Printf("ClashLens 本地监控核心 %s\n监听：%s\n", appVersion, endpoint)
		fmt.Println("此进程仅提供本机 API；请从 ClashLens 桌面应用查看连接。")
		if *demo {
			fmt.Println("当前为演示模式：连接数据均为模拟数据。")
		}
	}
	go func() {
		<-ctx.Done()
		shutdown, c := context.WithTimeout(context.Background(), 2*time.Second)
		defer c()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "监控服务停止：", err)
	}
}

func desktopHandshake(endpoint, token string) ([]byte, error) {
	return json.Marshal(struct {
		Endpoint string `json:"endpoint"`
		Token    string `json:"token"`
	}{Endpoint: endpoint, Token: token})
}
