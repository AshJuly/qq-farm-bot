//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

const (
	hkeyCurrentUser   = uintptr(0x80000001)
	keyRead           = 0x20019
	keySetValue       = 0x0002
	regSZ             = 1
	regDWORD          = 4
	internetOptChange = 39
	internetOptRefr   = 37
	mbOK              = 0x00000000
	mbIconInfo        = 0x00000040
	mbIconError       = 0x00000010
	mbTopMost         = 0x00040000
	internetSubKey    = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW   = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueEx = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueEx   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValue  = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey     = advapi32.NewProc("RegCloseKey")

	wininet                  = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
	user32                   = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW          = user32.NewProc("MessageBoxW")
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleCtrlHandle = kernel32.NewProc("SetConsoleCtrlHandler")
)

type ProxyBackup struct {
	ProxyEnable        uint32 `json:"proxy_enable"`
	HasProxyServer     bool   `json:"has_proxy_server"`
	ProxyServer        string `json:"proxy_server"`
	HasProxyOverride   bool   `json:"has_proxy_override"`
	ProxyOverride      string `json:"proxy_override"`
}

var (
	proxyMu       sync.Mutex
	proxyActive   bool
	savedBackup   *ProxyBackup
	backupFile    string
)

func utf16Ptr(s string) (*uint16, error) {
	return syscall.UTF16PtrFromString(s)
}

func regOpenInternetSettings(access uint32) (uintptr, error) {
	sub, err := utf16Ptr(internetSubKey)
	if err != nil {
		return 0, err
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(sub)),
		0,
		uintptr(access),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("RegOpenKeyExW failed: %d", r1)
	}
	return hKey, nil
}

func regReadDWORD(hKey uintptr, name string) (uint32, bool, error) {
	n, err := utf16Ptr(name)
	if err != nil {
		return 0, false, err
	}
	var valType uint32
	var val uint32
	size := uint32(4)
	r1, _, _ := procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 2 { // ERROR_FILE_NOT_FOUND
		return 0, false, nil
	}
	if r1 != 0 {
		return 0, false, fmt.Errorf("RegQueryValueExW(%s) failed: %d", name, r1)
	}
	return val, true, nil
}

func regReadString(hKey uintptr, name string) (string, bool, error) {
	n, err := utf16Ptr(name)
	if err != nil {
		return "", false, err
	}
	var valType uint32
	var size uint32
	r1, _, _ := procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 2 {
		return "", false, nil
	}
	if r1 != 0 {
		return "", false, fmt.Errorf("RegQueryValueExW(%s) size failed: %d", name, r1)
	}
	if size == 0 {
		return "", true, nil
	}
	buf := make([]uint16, size/2+1)
	r1, _, _ = procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 {
		return "", false, fmt.Errorf("RegQueryValueExW(%s) read failed: %d", name, r1)
	}
	return syscall.UTF16ToString(buf), true, nil
}

func regWriteDWORD(hKey uintptr, name string, val uint32) error {
	n, err := utf16Ptr(name)
	if err != nil {
		return err
	}
	r1, _, _ := procRegSetValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(n)),
		0,
		regDWORD,
		uintptr(unsafe.Pointer(&val)),
		4,
	)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(%s) failed: %d", name, r1)
	}
	return nil
}

func regWriteString(hKey uintptr, name string, val string) error {
	n, err := utf16Ptr(name)
	if err != nil {
		return err
	}
	u16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	byteLen := uint32(len(u16) * 2)
	r1, _, _ := procRegSetValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(n)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(byteLen),
	)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(%s) failed: %d", name, r1)
	}
	return nil
}

func regDeleteValue(hKey uintptr, name string) {
	n, err := utf16Ptr(name)
	if err != nil {
		return
	}
	_, _, _ = procRegDeleteValue.Call(hKey, uintptr(unsafe.Pointer(n)))
}

func refreshSystemProxy() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptChange, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptRefr, 0, 0)
}

func readCurrentSystemProxy() (*ProxyBackup, error) {
	hKey, err := regOpenInternetSettings(keyRead)
	if err != nil {
		return nil, err
	}
	defer procRegCloseKey.Call(hKey)

	enable, _, err := regReadDWORD(hKey, "ProxyEnable")
	if err != nil {
		return nil, err
	}
	server, hasServer, err := regReadString(hKey, "ProxyServer")
	if err != nil {
		return nil, err
	}
	override, hasOverride, err := regReadString(hKey, "ProxyOverride")
	if err != nil {
		return nil, err
	}
	return &ProxyBackup{
		ProxyEnable:      enable,
		HasProxyServer:   hasServer,
		ProxyServer:      server,
		HasProxyOverride: hasOverride,
		ProxyOverride:    override,
	}, nil
}

func applyProxyBackup(b *ProxyBackup) error {
	hKey, err := regOpenInternetSettings(keySetValue)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(hKey)

	if err := regWriteDWORD(hKey, "ProxyEnable", b.ProxyEnable); err != nil {
		return err
	}
	if b.HasProxyServer {
		if err := regWriteString(hKey, "ProxyServer", b.ProxyServer); err != nil {
			return err
		}
	} else {
		regDeleteValue(hKey, "ProxyServer")
	}
	if b.HasProxyOverride {
		if err := regWriteString(hKey, "ProxyOverride", b.ProxyOverride); err != nil {
			return err
		}
	} else {
		regDeleteValue(hKey, "ProxyOverride")
	}
	refreshSystemProxy()
	return nil
}

func enableSystemProxy(dataDir string, proxyAddr string) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	backupFile = filepath.Join(dataDir, "proxy_backup.json")

	// 如果上次异常断电留下了备份文件，复用最初的真实代理配置，避免把失效的本地端口当成原始配置
	var backup *ProxyBackup
	if raw, err := os.ReadFile(backupFile); err == nil {
		var prev ProxyBackup
		if json.Unmarshal(raw, &prev) == nil {
			backup = &prev
		}
	}
	if backup == nil {
		cur, err := readCurrentSystemProxy()
		if err != nil {
			return err
		}
		backup = cur
		raw, _ := json.MarshalIndent(backup, "", "  ")
		_ = os.WriteFile(backupFile, raw, 0600)
	}
	savedBackup = backup

	hKey, err := regOpenInternetSettings(keySetValue)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(hKey)

	if err := regWriteDWORD(hKey, "ProxyEnable", 1); err != nil {
		return err
	}
	if err := regWriteString(hKey, "ProxyServer", proxyAddr); err != nil {
		return err
	}
	if err := regWriteString(hKey, "ProxyOverride", "localhost;127.*;10.*;172.16.*;192.168.*;<local>"); err != nil {
		return err
	}
	refreshSystemProxy()
	proxyActive = true
	return nil
}

func restoreSystemProxy() {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	if !proxyActive && savedBackup == nil {
		return
	}
	if savedBackup != nil {
		_ = applyProxyBackup(savedBackup)
	}
	if backupFile != "" {
		_ = os.Remove(backupFile)
	}
	proxyActive = false
	savedBackup = nil
}

func installConsoleCloseHandler() {
	cb := syscall.NewCallback(func(ctrlType uint32) uintptr {
		// 无论是 Ctrl+C、Ctrl+Break、点右上角 X 关闭窗口、还是注销/关机，先立刻还原代理
		restoreSystemProxy()
		return 0
	})
	_, _, _ = procSetConsoleCtrlHandle.Call(cb, 1)
}

func showMessageBox(title, text string, isError bool) {
	t, err1 := utf16Ptr(title)
	m, err2 := utf16Ptr(text)
	if err1 != nil || err2 != nil {
		return
	}
	flags := uintptr(mbOK | mbTopMost | mbIconInfo)
	if isError {
		flags = uintptr(mbOK | mbTopMost | mbIconError)
	}
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}
