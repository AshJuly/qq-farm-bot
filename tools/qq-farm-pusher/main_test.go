package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInterceptBlocksAndSubmitsOnce(t *testing.T) {
	dir := t.TempDir()
	ca, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("loadOrCreateCA: %v", err)
	}
	leaf, err := ca.signHostCert(targetHost)
	if err != nil {
		t.Fatalf("signHostCert: %v", err)
	}

	var submitCount int32
	var received map[string]string
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/farm/code/submit" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		atomic.AddInt32(&submitCount, 1)
		_ = json.NewDecoder(r.Body).Decode(&received)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"code":"ok","message":"ok","data":{"account_id":"2","gid":"1000000001","nick":"TestPlayer"}}`)
	}))
	defer mockServer.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	pusher := newPusherServer(AppConfig{
		ServerURL: mockServer.URL,
		Token:     "agy_testtoken1234567890",
	}, leaf)
	go pusher.serve(ln)

	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	// 连续模拟两次重复 WS 请求（测试阻断 + 去重）
	for i := 0; i < 2; i++ {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = io.WriteString(conn, "CONNECT gate-obt.nqf.qq.com:443 HTTP/1.1\r\nHost: gate-obt.nqf.qq.com:443\r\n\r\n")
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("expected 200 CONNECT, got %q err=%v", statusLine, err)
		}
		for {
			line, _ := br.ReadString('\n')
			if line == "\r\n" || line == "\n" || line == "" {
				break
			}
		}

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: targetHost,
			RootCAs:    roots,
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("tls handshake #%d: %v", i, err)
		}
		_, _ = io.WriteString(tlsConn, "GET /prod/ws?os=Windows&ver=1.18.3.29_20261223&code=abcd1234efgh5678&platform=qq HTTP/1.1\r\nHost: gate-obt.nqf.qq.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		respReader := bufio.NewReader(tlsConn)
		resp, err := http.ReadResponse(respReader, nil)
		if err != nil {
			t.Fatalf("read blocked response #%d: %v", i, err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 blocked, got %d", resp.StatusCode)
		}
		_ = tlsConn.Close()
	}

	select {
	case res := <-pusher.doneCh:
		if !res.OK || res.Data.Nick != "TestPlayer" {
			t.Fatalf("unexpected result: %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for submit result")
	}

	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&submitCount); got != 1 {
		t.Fatalf("expected exactly 1 submit due to dedup, got %d", got)
	}
	if received["code"] != "abcd1234efgh5678" || received["client_version"] != "1.18.3.29_20261223" || received["token"] != "agy_testtoken1234567890" {
		t.Fatalf("unexpected submitted payload: %+v", received)
	}
}
