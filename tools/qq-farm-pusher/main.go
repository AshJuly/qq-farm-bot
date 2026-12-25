package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	targetHost       = "gate-obt.nqf.qq.com"
	targetPathPrefix = "/prod/ws"
	defaultServerURL = "https://your-farm-domain.example.com"
)

type AppConfig struct {
	ServerURL string `json:"server_url"`
	Token     string `json:"token"`
}

type SubmitResponse struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Error   string `json:"error"`
	Data    struct {
		AccountID string `json:"account_id"`
		GID       string `json:"gid"`
		Nick      string `json:"nick"`
	} `json:"data"`
}

type PusherServer struct {
	cfg        AppConfig
	leafCert   tls.Certificate
	directHTTP *http.Client
	doneCh     chan SubmitResponse

	mu           sync.Mutex
	lastCode     string
	lastPushTime time.Time
	succeeded    bool
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "***" + s[len(s)-4:]
}

func getDataDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = home
	}
	dir := filepath.Join(base, "QQFarmPusher")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

func parseTokenInput(raw string, fallbackServer string) (serverURL, token string) {
	raw = strings.TrimSpace(raw)
	serverURL = strings.TrimRight(strings.TrimSpace(fallbackServer), "/")
	if serverURL == "" {
		serverURL = defaultServerURL
	}
	if raw == "" {
		return serverURL, ""
	}
	// 支持直接粘贴完整链接（如 https://your-farm-domain.example.com/...?token=agy_xxx）
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if u, err := url.Parse(raw); err == nil {
			if u.Scheme != "" && u.Host != "" {
				serverURL = u.Scheme + "://" + u.Host
			}
			if t := strings.TrimSpace(u.Query().Get("token")); t != "" {
				return serverURL, t
			}
		}
	}
	// 支持粘贴多行 farm-token.txt 内容
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:idx]))
			v := strings.TrimSpace(line[idx+1:])
			switch k {
			case "server", "server_url", "url":
				if v != "" {
					serverURL = strings.TrimRight(v, "/")
				}
			case "token", "upload_token":
				if v != "" {
					token = v
				}
			}
		} else if token == "" {
			token = line
		}
	}
	return serverURL, token
}

func loadAdjacentTokenFile() (AppConfig, bool) {
	exe, err := os.Executable()
	if err != nil {
		return AppConfig{}, false
	}
	candidates := []string{
		filepath.Join(filepath.Dir(exe), "farm-token.txt"),
		"farm-token.txt",
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		srv, tok := parseTokenInput(string(raw), defaultServerURL)
		if tok != "" {
			return AppConfig{ServerURL: srv, Token: tok}, true
		}
	}
	return AppConfig{}, false
}

func loadSavedConfig(dataDir string) (AppConfig, bool) {
	p := filepath.Join(dataDir, "config.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return AppConfig{}, false
	}
	var cfg AppConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return AppConfig{}, false
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	cfg.Token = strings.TrimSpace(cfg.Token)
	if cfg.ServerURL == "" {
		cfg.ServerURL = defaultServerURL
	}
	return cfg, cfg.Token != ""
}

func saveConfig(dataDir string, cfg AppConfig) {
	p := filepath.Join(dataDir, "config.json")
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	_ = os.WriteFile(p, raw, 0600)
}

func newDirectHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, // 严禁回环经过自己刚设置的 Windows 系统代理
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}

func newPusherServer(cfg AppConfig, leafCert tls.Certificate) *PusherServer {
	return &PusherServer{
		cfg:        cfg,
		leafCert:   leafCert,
		directHTTP: newDirectHTTPClient(),
		doneCh:     make(chan SubmitResponse, 1),
	}
}

func (p *PusherServer) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleClient(conn)
	}
}

func (p *PusherServer) handleClient(clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(60 * time.Second))
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		_ = clientConn.SetDeadline(time.Time{})
		p.handleConnect(clientConn, req.Host)
		return
	}

	// 普通明文 HTTP 请求透明直连转发（绝不解密非目标域名）
	p.handlePlainHTTP(clientConn, req)
}

func (p *PusherServer) handlePlainHTTP(clientConn net.Conn, req *http.Request) {
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.Header.Del("Proxy-Connection")
	resp, err := p.directHTTP.Transport.RoundTrip(req)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(clientConn)
}

func (p *PusherServer) handleConnect(clientConn net.Conn, hostPort string) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		port = "443"
	}
	targetAddr := net.JoinHostPort(host, port)

	// 严格白名单：仅解密 gate-obt.nqf.qq.com，其余全部原样 TCP 透传
	if !strings.EqualFold(host, targetHost) {
		upstream, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
		if err != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upstream, clientConn)
			if tc, ok := upstream.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upstream)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()
		return
	}

	// 命中目标域名 gate-obt.nqf.qq.com：本地 TLS 终止
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{p.leafCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		fmt.Printf("[警告] 与 QQ 客户端本地 TLS 握手失败（请确认已信任证书）: %v\n", err)
		return
	}

	_ = tlsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	innerReader := bufio.NewReader(tlsConn)
	innerReq, err := http.ReadRequest(innerReader)
	if err != nil {
		return
	}

	// 严格阻断原请求，绝不放行给腾讯服务器（防止客户端抢先消费一次性 code）
	_, _ = io.WriteString(tlsConn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nBlocked by QQFarm Helper\n")
	_ = tlsConn.Close()

	if !strings.HasPrefix(innerReq.URL.Path, targetPathPrefix) {
		return
	}
	q := innerReq.URL.Query()
	code := strings.TrimSpace(q.Get("code"))
	ver := strings.TrimSpace(q.Get("ver"))
	if ver == "" {
		ver = strings.TrimSpace(q.Get("client_version"))
	}
	if code == "" {
		return
	}
	go p.submitCapturedCode(code, ver)
}

func (p *PusherServer) submitCapturedCode(code, clientVersion string) {
	now := time.Now()
	p.mu.Lock()
	if p.succeeded {
		p.mu.Unlock()
		return
	}
	if code == p.lastCode && now.Sub(p.lastPushTime) < 15*time.Second {
		fmt.Printf("[跳过] 忽略重复重试 code=%s（原请求已继续阻断）\n", maskSecret(code))
		p.mu.Unlock()
		return
	}
	p.lastCode = code
	p.lastPushTime = now
	p.mu.Unlock()

	fmt.Printf("[截获] 拿到一次性 code=%s (ver=%s)，原请求已阻断，正在推给服务端握手...\n",
		maskSecret(code), nonEmpty(clientVersion, "默认"))

	payload := map[string]string{
		"token": p.cfg.Token,
		"code":  code,
	}
	if clientVersion != "" {
		payload["client_version"] = clientVersion
	}
	bodyBytes, _ := json.Marshal(payload)

	submitURL := strings.TrimRight(p.cfg.ServerURL, "/") + "/api/farm/code/submit"
	req, err := http.NewRequest(http.MethodPost, submitURL, bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Printf("[失败] 构造请求失败: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Upload-Token", p.cfg.Token)

	resp, err := p.directHTTP.Do(req)
	if err != nil {
		fmt.Printf("[失败] 连接服务端失败: %v（请检查网络，可在农场点「重新连接」重试）\n", err)
		return
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var result SubmitResponse
	_ = json.Unmarshal(rawResp, &result)

	if resp.StatusCode == http.StatusOK && result.OK {
		p.mu.Lock()
		p.succeeded = true
		p.mu.Unlock()
		select {
		case p.doneCh <- result:
		default:
		}
		return
	}

	reason := nonEmpty(result.Message, result.Error, fmt.Sprintf("HTTP %d", resp.StatusCode))
	fmt.Printf("[失败] 服务端返回: %s (code=%s)\n", reason, result.Code)
	if result.Code == "token_invalid" || result.Code == "token_expired" || result.Code == "gid_bound_other_user" {
		select {
		case p.doneCh <- result:
		default:
		}
		return
	}
	fmt.Println("提示：可在 QQ 农场弹窗里点一下【重新连接】，助手会自动再截一次新 code。")
}

func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func waitBeforeExit() {
	fmt.Print("\n按回车键关闭窗口...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func main() {
	flagToken := flag.String("token", "", "专属推码口令 (agy_...)")
	flagServer := flag.String("server", "", "服务端公网地址 (通过 farm-token.txt 或 --server 指定)")
	flagReset := flag.Bool("reset", false, "清除已保存的口令并重新输入")
	flagUninstallCA := flag.Bool("uninstall-ca", false, "卸载本机证书并退出")
	flagRestoreProxy := flag.Bool("restore-proxy", false, "仅恢复 Windows 系统代理并退出")
	flag.Parse()

	fmt.Println("====================================================")
	fmt.Println("   QQ 经典农场 · 免配置一键取码助手 (仅本机运行)")
	fmt.Println("   白名单锁死: 仅解密 gate-obt.nqf.qq.com")
	fmt.Println("====================================================")

	dataDir, err := getDataDir()
	if err != nil {
		fmt.Printf("[错误] 无法初始化配置目录: %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}

	if *flagRestoreProxy {
		backupFile = filepath.Join(dataDir, "proxy_backup.json")
		if raw, err := os.ReadFile(backupFile); err == nil {
			var b ProxyBackup
			if json.Unmarshal(raw, &b) == nil {
				_ = applyProxyBackup(&b)
				_ = os.Remove(backupFile)
				fmt.Println("[完成] 已从备份还原 Windows 系统代理。")
				waitBeforeExit()
				return
			}
		}
		fmt.Println("[提示] 未找到代理备份文件（当前无需恢复）。")
		waitBeforeExit()
		return
	}

	ca, err := loadOrCreateCA(dataDir)
	if err != nil {
		fmt.Printf("[错误] %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}

	if *flagUninstallCA {
		if err := ca.uninstallFromWindows(); err != nil {
			fmt.Printf("[错误] %v\n", err)
		} else {
			fmt.Println("[完成] 已从当前用户根证书库卸载 QQFarm Local Helper CA。")
		}
		waitBeforeExit()
		return
	}

	// 1. 读取配置（优先级：命令行 > 同目录 farm-token.txt > 已保存配置 > 首次手动粘贴）
	var cfg AppConfig
	if *flagReset {
		_ = os.Remove(filepath.Join(dataDir, "config.json"))
	}
	if strings.TrimSpace(*flagToken) != "" {
		srv, tok := parseTokenInput(*flagToken, *flagServer)
		cfg = AppConfig{ServerURL: srv, Token: tok}
		saveConfig(dataDir, cfg)
	} else if adj, ok := loadAdjacentTokenFile(); ok && !*flagReset {
		cfg = adj
		saveConfig(dataDir, cfg)
		fmt.Printf("[配置] 已自动加载同目录 farm-token.txt (口令: %s)\n", maskSecret(cfg.Token))
	} else if saved, ok := loadSavedConfig(dataDir); ok {
		cfg = saved
		fmt.Printf("[配置] 已加载本地保存口令: %s（如需更换可运行 --reset）\n", maskSecret(cfg.Token))
	} else {
		fmt.Println("首次使用，请粘贴群机器人私聊发给你的【专属推码口令】或【专属链接】后按回车：")
		fmt.Print("> ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		srv, tok := parseTokenInput(line, *flagServer)
		if tok == "" {
			fmt.Println("[错误] 未输入有效口令，程序退出。")
			waitBeforeExit()
			os.Exit(1)
		}
		cfg = AppConfig{ServerURL: srv, Token: tok}
		saveConfig(dataDir, cfg)
		fmt.Printf("[配置] 口令已保存 (%s)，下次双击可直接秒用！\n", maskSecret(cfg.Token))
	}
	if *flagServer != "" {
		cfg.ServerURL = strings.TrimRight(strings.TrimSpace(*flagServer), "/")
	}

	// 2. 安装/检查本机唯一 CA 证书
	if err := ca.ensureTrustedByWindows(); err != nil {
		fmt.Printf("[错误] %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}
	leafCert, err := ca.signHostCert(targetHost)
	if err != nil {
		fmt.Printf("[错误] 生成目标域名证书失败: %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}

	// 3. 启动本地随机端口代理（不与 ProxyPin/Clash 端口冲突）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("[错误] 启动本地代理失败: %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}
	defer ln.Close()
	proxyAddr := ln.Addr().String()

	installConsoleCloseHandler()
	defer restoreSystemProxy()

	if err := enableSystemProxy(dataDir, proxyAddr); err != nil {
		fmt.Printf("[错误] 设置 Windows 系统代理失败: %v\n", err)
		waitBeforeExit()
		os.Exit(1)
	}

	srv := newPusherServer(cfg, leafCert)
	go srv.serve(ln)

	fmt.Println()
	fmt.Printf("[就绪] 本地代理已自动开启 (%s)，退出时会自动还原系统代理。\n", proxyAddr)
	fmt.Println("----------------------------------------------------")
	fmt.Println("👉 现在请打开【电脑版 QQ】→ 点进【QQ 经典农场】")
	fmt.Println("   （农场弹「网络异常」属于正常拦截，无需点重新连接，等 3 秒看这里即可）")
	fmt.Println("----------------------------------------------------")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case res := <-srv.doneCh:
		// 拿到最终结果，先立刻还原系统代理！
		restoreSystemProxy()
		_ = ln.Close()
		if res.OK {
			msg := fmt.Sprintf(
				"登录成功！挂机已恢复在线。\n\n昵称：%s\nGID：%s\n账号 ID：%s\n\nWindows 系统代理已自动还原，可直接关闭电脑上的农场窗口。",
				nonEmpty(res.Data.Nick, "未知"),
				nonEmpty(res.Data.GID, "未知"),
				nonEmpty(res.Data.AccountID, "未知"),
			)
			fmt.Println("\n✅ " + strings.ReplaceAll(msg, "\n\n", "\n"))
			showMessageBox("QQ 农场取码助手 - 登录成功", msg, false)
			return
		}
		if res.Code == "token_invalid" || res.Code == "token_expired" {
			_ = os.Remove(filepath.Join(dataDir, "config.json"))
		}
		errMsg := fmt.Sprintf("登录失败：%s (%s)\n\n如提示口令失效，请在 QQ 发「农场取码」重新获取，重新双击本程序粘贴新口令即可。\nWindows 系统代理已自动还原。",
			nonEmpty(res.Message, res.Error, "未知错误"), res.Code)
		fmt.Println("\n❌ " + errMsg)
		showMessageBox("QQ 农场取码助手 - 登录失败", errMsg, true)
		if errors.Is(err, nil) {
			os.Exit(1)
		}
	case <-sigCh:
		restoreSystemProxy()
		fmt.Println("\n[退出] 已自动还原 Windows 系统代理。")
	}
}
