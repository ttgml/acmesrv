package acme

import (
	"log"
	"time"
)

// 时间配置常量
const (
	DefaultNonceExpiration = 15 * time.Minute // Nonce默认过期时间：15分钟
)

// SetCertValidityDays sets the certificate validity period in days
func (s *Service) SetCertValidityDays(days int) {
	if days > 0 {
		s.certValidityDays = days
	}
}

// CleanupExpiredNonces removes expired nonces to prevent memory growth
func (s *Service) CleanupExpiredNonces() {
	s.nonceMutex.Lock()
	defer s.nonceMutex.Unlock()

	now := time.Now()
	for nonce, expiration := range s.nonces {
		if now.After(expiration) {
			delete(s.nonces, nonce)
		}
	}
}

// StartCleanupRoutine starts a background routine that periodically removes
// expired nonces to bound memory usage.
func (s *Service) StartCleanupRoutine() {
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			s.CleanupExpiredNonces()
		}
	}()
	log.Println("Started nonce cleanup routine")
}
