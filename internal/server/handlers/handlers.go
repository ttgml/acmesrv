package handlers

import (
	"acmesrv/internal/acme"
)

// Service represents the ACME service interface
type Service interface {
	Directory(baseURL string) map[string]interface{}
	NewNonce() string
	GetAccountByJWK(jwk map[string]interface{}) (*acme.Account, bool)
	GetAccountByID(id string) (*acme.Account, error)
	GetOrderByID(id string) (*acme.Order, error)
	NewAccount(jwk map[string]interface{}, contact []string, termsAgreed bool) (*acme.Account, error)
	UpdateAccount(id string, updates map[string]interface{}) (*acme.Account, error)
	GenerateAccountID(jwk map[string]interface{}) (string, error)
	NewOrder(accountID string, identifiers []acme.Identifier, notBefore, notAfter string) (*acme.Order, error)
	CreateChallenge(orderID, challengeType string) (*acme.Challenge, error)
	ValidateChallenge(challengeID string) error
	FinalizeOrder(orderID string, csrData []byte) (string, error)
	GetCertDir() string
}

// HandlerGroup represents a group of ACME handlers
type HandlerGroup struct {
	Service Service
	Debug   bool
}

// NewHandlerGroup creates a new handler group
func NewHandlerGroup(service Service, debug bool) *HandlerGroup {
	return &HandlerGroup{
		Service: service,
		Debug:   debug,
	}
}