package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type LocalCA struct {
	CertPath   string
	KeyPath    string
	Cert       *x509.Certificate
	Key        *rsa.PrivateKey
	Thumbprint string
}

func loadOrCreateCA(dataDir string) (*LocalCA, error) {
	certPath := filepath.Join(dataDir, "ca.crt")
	keyPath := filepath.Join(dataDir, "ca.key")

	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if err1 == nil && err2 == nil {
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb != nil && kb != nil {
			cert, errC := x509.ParseCertificate(cb.Bytes)
			key, errK := x509.ParsePKCS1PrivateKey(kb.Bytes)
			if errC == nil && errK == nil && time.Now().Before(cert.NotAfter.Add(-24*time.Hour)) {
				sum := sha1.Sum(cert.Raw)
				return &LocalCA{
					CertPath:   certPath,
					KeyPath:    keyPath,
					Cert:       cert,
					Key:        key,
					Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:])),
				}, nil
			}
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("生成本机根证书私钥失败: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	ski := make([]byte, 20)
	_, _ = rand.Read(ski)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "QQFarm Local Helper CA",
			Organization: []string{"QQFarm Local Helper"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		SubjectKeyId:          ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("签发本机根证书失败: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyOut := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certPath, certOut, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyOut, 0600); err != nil {
		return nil, err
	}

	sum := sha1.Sum(der)
	return &LocalCA{
		CertPath:   certPath,
		KeyPath:    keyPath,
		Cert:       cert,
		Key:        key,
		Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:])),
	}, nil
}

func (ca *LocalCA) signHostCert(host string) (tls.Certificate, error) {
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		DNSNames:    []string{host},
		NotBefore:   time.Now().Add(-1 * time.Hour),
		NotAfter:    time.Now().AddDate(0, 1, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &leafKey.PublicKey, ca.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  leafKey,
	}, nil
}

func (ca *LocalCA) isTrustedByWindows() bool {
	cmd := exec.Command("certutil", "-user", "-verifystore", "Root", ca.Thumbprint)
	err := cmd.Run()
	return err == nil
}

func (ca *LocalCA) ensureTrustedByWindows() error {
	if ca.isTrustedByWindows() {
		return nil
	}
	fmt.Println("首次运行需要信任本机专属证书（仅用于解密 gate-obt.nqf.qq.com）。")
	fmt.Println("请在弹出的 Windows 安全警告窗口中点击【是】...")
	cmd := exec.Command("certutil", "-user", "-addstore", "Root", ca.CertPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("安装本机证书失败（你是否点了取消？）: %v\n%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (ca *LocalCA) uninstallFromWindows() error {
	cmd := exec.Command("certutil", "-user", "-delstore", "Root", ca.Thumbprint)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("卸载证书失败: %v\n%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
