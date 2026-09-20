package acme

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// CRLManager 管理证书吊销列表
type CRLManager struct {
	ca            *CA
	db            *Database
	crlDays       int
	crlURL        string
	crlData       []byte       // 缓存的 CRL 数据
	crlNumber     *big.Int     // CRL 序列号
	crlNextUpdate time.Time    // 下次更新时间
	mu            sync.RWMutex // 保护 CRL 数据
	crlCacheValid bool         // CRL 缓存是否有效
}

// NewCRLManager 创建 CRL 管理器
func NewCRLManager(ca *CA, db *Database, crlDays int, crlURL string) *CRLManager {
	return &CRLManager{
		ca:        ca,
		db:        db,
		crlDays:   crlDays,
		crlURL:    crlURL,
		crlNumber: big.NewInt(1),
	}
}

// GenerateCRL 生成 CRL
func (m *CRLManager) GenerateCRL() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 获取所有已吊销的证书
	revokedCerts, err := m.db.GetRevokedCertificates()
	if err != nil {
		return nil, fmt.Errorf("failed to get revoked certificates: %v", err)
	}

	// 转换为 pkix.RevokedCertificate
	var revokedList []pkix.RevokedCertificate
	for _, cert := range revokedCerts {
		if cert.RevokedAt == nil {
			continue
		}

		// 解析序列号
		serialNumber := new(big.Int)
		serialNumber.SetString(cert.SerialNumber, 10)

		revokedList = append(revokedList, pkix.RevokedCertificate{
			SerialNumber:   serialNumber,
			RevocationTime: *cert.RevokedAt,
		})
	}

	// 创建 CRL 模板
	now := time.Now()
	template := x509.RevocationList{
		Issuer:              m.ca.Certificate.Subject,
		ThisUpdate:          now,
		NextUpdate:          now.AddDate(0, 0, m.crlDays),
		RevokedCertificates: revokedList,
		Number:              m.crlNumber,
		ExtraExtensions: []pkix.Extension{
			// Authority Key Identifier
			{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 35},
				Value: m.ca.Certificate.SubjectKeyId,
			},
		},
	}

	// 生成 CRL - 需要将 PrivateKey 转换为 crypto.Signer（同时支持 RSA 与 ECDSA）
	privateKey, ok := m.ca.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type for CRL generation")
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, &template, m.ca.Certificate, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create CRL: %v", err)
	}

	// 编码为 PEM
	crlPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlBytes,
	})

	// 更新缓存
	m.crlData = crlPEM
	m.crlNextUpdate = template.NextUpdate
	m.crlCacheValid = true

	// 增加 CRL 序列号
	m.crlNumber.Add(m.crlNumber, big.NewInt(1))

	return crlPEM, nil
}

// GetCRL 获取 CRL（带缓存）
func (m *CRLManager) GetCRL() ([]byte, error) {
	m.mu.RLock()
	// 检查缓存是否有效
	if m.crlCacheValid && time.Now().Before(m.crlNextUpdate) {
		m.mu.RUnlock()
		return m.crlData, nil
	}
	m.mu.RUnlock()

	// 缓存无效，生成新的 CRL
	return m.GenerateCRL()
}

// InvalidateCache 使缓存失效（在证书吊销时调用）
func (m *CRLManager) InvalidateCache() {
	m.mu.Lock()
	m.crlCacheValid = false
	m.mu.Unlock()
}

// GetNextUpdate 获取下次更新时间
func (m *CRLManager) GetNextUpdate() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.crlNextUpdate
}

// IsCRLConfigured 检查 CRL 是否已配置
func (m *CRLManager) IsCRLConfigured() bool {
	return m.crlURL != ""
}
