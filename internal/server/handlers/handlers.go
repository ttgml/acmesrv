package handlers

import (
	"acmesrv/internal/acme"
)

// Service represents the ACME service interface
type Service interface {
	Directory(baseURL string) map[string]interface{}
	NewNonce() string
	ValidateNonce(nonce string) bool
	GetAccountByJWK(jwk map[string]interface{}) (*acme.Account, bool)
	GetAccountByID(id string) (*acme.Account, error)
	GetOrderByID(id string) (*acme.Order, error)
	GetOrdersByAccountID(accountID string) ([]*acme.Order, error)
	GetCertificateByID(id string) (*acme.Certificate, error)
	GetCertificateBySerialNumber(serialNumber string) (*acme.Certificate, error)
	NewAccount(jwk map[string]interface{}, contact []string, termsAgreed bool) (*acme.Account, error)
	UpdateAccount(id string, updates map[string]interface{}) (*acme.Account, error)
	UpdateAccountKey(accountID string, newJWK map[string]interface{}) error
	GenerateAccountID(jwk map[string]interface{}) (string, error)
	NewOrder(accountID string, identifiers []acme.Identifier, notBefore, notAfter string) (*acme.Order, error)
	CreateChallenge(orderID, challengeType string, identifierIndex int) (*acme.Challenge, error)
	GetChallengeByID(id string) (*acme.Challenge, error)
	GetChallengeByToken(token string) (*acme.Challenge, error)
	ValidateChallenge(challengeID string) (*acme.Challenge, error)
	GetChallengesByOrderID(orderID string) ([]*acme.Challenge, error)
	FinalizeOrder(orderID string, csrData []byte) (string, error)
	RevokeCertificate(accountID string, certData []byte, reason int) error
	SaveAuthorization(authz *acme.Authorization) error
	GetAuthorizationByID(id string) (*acme.Authorization, error)
	GetAuthorizationsByOrderID(orderID string) ([]*acme.Authorization, error)
	CheckRateLimit(identifier string) bool
	CheckRateLimitWithRetry(identifier string) (bool, int)
	GetCRL() ([]byte, error)
	IsCRLConfigured() bool
	ShouldSkipHTTP01() bool
	ShouldSkipDNS01() bool
}

// HandlerGroup represents a group of ACME handlers
type HandlerGroup struct {
	Service    Service
	Debug      bool
	TrustProxy bool // trust X-Forwarded-* headers (only when behind a trusted proxy)
}

// NewHandlerGroup creates a new handler group
func NewHandlerGroup(service Service, debug bool, trustProxy bool) *HandlerGroup {
	return &HandlerGroup{
		Service:    service,
		Debug:      debug,
		TrustProxy: trustProxy,
	}
}
