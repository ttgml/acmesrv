package acme

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// Service represents the ACME service
type Service struct {
	ca               *CA
	skipHTTP01       bool
	skipDNS01        bool
	db               *Database
	nonces           map[string]time.Time // Store nonces with expiration time
	nonceMutex       sync.RWMutex         // Mutex for nonce map access
	certValidityDays int                  // Certificate validity period in days
}

// NewService creates a new ACME service
func NewService(ca *CA, skipHTTP01, skipDNS01 bool, db *Database) *Service {
	return &Service{
		ca:               ca,
		skipHTTP01:       skipHTTP01,
		skipDNS01:        skipDNS01,
		db:               db,
		nonces:           make(map[string]time.Time),
		certValidityDays: 90, // Default to 90 days
	}
}

// Directory returns the ACME directory
func (s *Service) Directory(baseURL string) map[string]interface{} {
	return map[string]interface{}{
		"newNonce":   fmt.Sprintf("%s/new-nonce", baseURL),
		"newAccount": fmt.Sprintf("%s/new-account", baseURL),
		"newOrder":   fmt.Sprintf("%s/new-order", baseURL),
		"revokeCert": fmt.Sprintf("%s/revoke-cert", baseURL),
		"keyChange":  fmt.Sprintf("%s/key-change", baseURL),
		"meta": map[string]interface{}{
			"caaIdentities":  []string{"acmesrv"},
			"termsOfService": fmt.Sprintf("%s/documents/tos.pdf", baseURL),
			"website":        fmt.Sprintf("%s/", baseURL),
			"openSource":     fmt.Sprintf("%s/", baseURL),
		},
	}
}

// NewNonce generates a new nonce and stores it
func (s *Service) NewNonce() string {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	nonceStr := base64.RawURLEncoding.EncodeToString(nonce)

	s.nonceMutex.Lock()
	defer s.nonceMutex.Unlock()

	// Store nonce with configured expiration
	s.nonces[nonceStr] = time.Now().Add(DefaultNonceExpiration)

	return nonceStr
}

// ValidateNonce validates and consumes a nonce
func (s *Service) ValidateNonce(nonce string) bool {
	s.nonceMutex.Lock()
	defer s.nonceMutex.Unlock()

	// Check if nonce exists and is not expired
	expiration, exists := s.nonces[nonce]
	if !exists {
		return false
	}

	// Check expiration
	if time.Now().After(expiration) {
		delete(s.nonces, nonce)
		return false
	}

	// Consume the nonce (single use)
	delete(s.nonces, nonce)
	return true
}
