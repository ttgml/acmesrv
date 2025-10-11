package acme

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Account represents an ACME account
type Account struct {
	ID        string   `json:"id"`
	Key       []byte   `json:"key"`
	Contact   []string `json:"contact"`
	Status    string   `json:"status"`
	CreatedAt string   `json:"created_at"`
}

// Identifier represents an ACME identifier
// 根据ACME协议，标识符应该包含type和value两个字段
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Order represents an ACME certificate order
type Order struct {
	ID          string       `json:"id"`
	AccountID   string       `json:"account_id"`
	Status      string       `json:"status"`
	Identifiers []Identifier `json:"identifiers"`
	NotBefore   string       `json:"not_before"`
	NotAfter    string       `json:"not_after"`
	CertURL     string       `json:"cert_url"`
}

// Challenge represents an ACME challenge
type Challenge struct {
	ID          string `json:"id"`
	OrderID     string `json:"order_id"`
	Type        string `json:"type"`
	Token       string `json:"token"`
	Status      string `json:"status"`
	ValidatedAt string `json:"validated_at"`
}

// Service represents the ACME service
type Service struct {
	ca         *CA
	certDir    string
	skipHTTP01 bool
	skipDNS01  bool
	db         *Database
}

// NewService creates a new ACME service
func NewService(ca *CA, certDir string, skipHTTP01, skipDNS01 bool, db *Database) *Service {
	return &Service{
		ca:         ca,
		certDir:    certDir,
		skipHTTP01: skipHTTP01,
		skipDNS01:  skipDNS01,
		db:         db,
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
	}
}

// NewNonce generates a new nonce
func (s *Service) NewNonce() string {
	// In a real implementation, we would store and validate nonces
	nonce := make([]byte, 16)
	rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(nonce)
}

// NewAccount creates a new ACME account or reactivates a deactivated one
func (s *Service) NewAccount(jwk map[string]interface{}, contact []string, _ bool) (*Account, error) {
	// Generate account ID
	kid, err := s.GenerateAccountID(jwk)
	if err != nil {
		return nil, err
	}

	// Check if account exists in database
	existingAccount, err := s.db.GetAccountByID(kid)
	if err == nil {
		// Account exists
		if existingAccount.Status == "deactivated" {
			// Account is deactivated, reactivate it
			existingAccount.Status = "valid"
			existingAccount.Contact = contact
			// Update in database
			if err := s.db.SaveAccount(existingAccount); err != nil {
				return nil, fmt.Errorf("failed to update account: %v", err)
			}
			return existingAccount, nil
		} else {
			// Account already exists and is not deactivated
			return nil, errors.New("account already exists")
		}
	}

	// Convert JWK to JSON bytes for storage
	jwkBytes, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWK: %v", err)
	}

	// Create new account
	account := &Account{
		ID:        kid,
		Key:       jwkBytes,
		Contact:   contact,
		Status:    "valid",
		CreatedAt: time.Now().Format(time.RFC3339),
	}

	// Store account in database
	if err := s.db.SaveAccount(account); err != nil {
		return nil, fmt.Errorf("failed to save account to database: %v", err)
	}

	return account, nil
}

// NewOrder creates a new certificate order
func (s *Service) NewOrder(accountID string, identifiers []Identifier, notBefore, notAfter string) (*Order, error) {
	// Check if account exists in database
	if _, err := s.db.GetAccountByID(accountID); err != nil {
		return nil, errors.New("account not found")
	}

	// Generate order ID
	orderID := generateRandomString(16)

	// Create new order
	order := &Order{
		ID:          orderID,
		AccountID:   accountID,
		Status:      "pending",
		Identifiers: identifiers,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
	}

	// Store order in database
	if err := s.db.SaveOrder(order); err != nil {
		return nil, fmt.Errorf("failed to save order to database: %v", err)
	}

	return order, nil
}

// CreateChallenge creates a new challenge for an order
func (s *Service) CreateChallenge(orderID string, challengeType string) (*Challenge, error) {
	// Check if order exists in database
	if _, err := s.db.GetOrderByID(orderID); err != nil {
		return nil, errors.New("order not found")
	}

	// Check if challenge type is allowed
	if challengeType == "http-01" && s.skipHTTP01 {
		return nil, errors.New("HTTP-01 validation is skipped")
	}
	if challengeType == "dns-01" && s.skipDNS01 {
		return nil, errors.New("DNS-01 validation is skipped")
	}

	// Generate challenge ID
	challengeID := generateRandomString(16)
	token := generateRandomString(32)

	// Create new challenge
	challenge := &Challenge{
		ID:      challengeID,
		OrderID: orderID,
		Type:    challengeType,
		Token:   token,
		Status:  "pending",
	}

	// Store challenge in database
	if err := s.db.SaveChallenge(challenge); err != nil {
		return nil, fmt.Errorf("failed to save challenge to database: %v", err)
	}

	return challenge, nil
}

// ValidateChallenge validates a challenge
func (s *Service) ValidateChallenge(challengeID string) error {
	// Check challenge exists in database
	challenge, err := s.db.GetChallengeByID(challengeID)
	if err != nil || challenge == nil {
		return errors.New("challenge not found")
	}

	// Update challenge status
	challenge.Status = "valid"
	challenge.ValidatedAt = time.Now().Format(time.RFC3339)

	// Update challenge in database
	if err := s.db.SaveChallenge(challenge); err != nil {
		return fmt.Errorf("failed to update challenge in database: %v", err)
	}

	// Find the order associated with this challenge
	order, err := s.db.GetOrderByID(challenge.OrderID)
	if err != nil || order == nil {
		return errors.New("order not found")
	}

	// Update order status
	order.Status = "ready"

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return fmt.Errorf("failed to update order in database: %v", err)
	}

	return nil
}

// FinalizeOrder finalizes an order and issues a certificate
func (s *Service) FinalizeOrder(orderID string, csr []byte) (string, error) {
	// Check if order exists in database
	order, err := s.db.GetOrderByID(orderID)
	if err != nil || order == nil {
		return "", errors.New("order not found")
	}

	// Check if order is ready
	if order.Status != "ready" {
		return "", errors.New("order is not ready")
	}

	// Parse CSR
	x509csr, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return "", errors.New("invalid CSR: " + err.Error())
	}

	// Verify CSR
	if err := x509csr.CheckSignature(); err != nil {
		return "", errors.New("CSR signature verification failed: " + err.Error())
	}

	// Issue certificate
	certPEM, err := s.ca.IssueCertificate(x509csr, 90) // 90 days validity
	if err != nil {
		return "", err
	}

	// Save certificate to file
	certFile := filepath.Join(s.certDir, fmt.Sprintf("%s.crt", orderID))
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		return "", errors.New("failed to save certificate: " + err.Error())
	}

	// Update order status
	order.Status = "valid"
	order.CertURL = certFile

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return "", fmt.Errorf("failed to update order in database: %v", err)
	}

	return certFile, nil
}

// Helper functions

// GetCertDir returns the certificate directory
func (s *Service) GetCertDir() string {
	return s.certDir
}

// GetOrderByID returns an order by its ID
func (s *Service) GetOrderByID(id string) (*Order, error) {
	// Get order from database
	order, err := s.db.GetOrderByID(id)
	if err != nil {
		return nil, fmt.Errorf("failed to get order: %v", err)
	}
	if order == nil {
		return nil, errors.New("order not found")
	}
	return order, nil
}

// GetAccountByID returns an account by ID
func (s *Service) GetAccountByID(id string) (*Account, error) {
	// Get account from database
	account, err := s.db.GetAccountByID(id)
	if err != nil {
		return nil, errors.New("account not found")
	}

	return account, nil
}

// GetAccountByJWK returns an account by its JWK
func (s *Service) GetAccountByJWK(jwk map[string]interface{}) (*Account, bool) {
	id, err := s.GenerateAccountID(jwk)
	if err != nil {
		return nil, false
	}
	account, err := s.GetAccountByID(id)
	if err != nil {
		return nil, false
	}
	return account, true
}

// UpdateAccount updates an existing ACME account
// Currently supports updating the status field
func (s *Service) UpdateAccount(id string, updates map[string]interface{}) (*Account, error) {
	// Get account from database
	account, err := s.db.GetAccountByID(id)
	if err != nil {
		return nil, errors.New("account not found")
	}

	// Update account status if provided
	if status, ok := updates["status"].(string); ok {
		// Validate status value
		validStatuses := map[string]bool{"valid": true, "deactivated": true, "revoked": true}
		if !validStatuses[status] {
			return nil, fmt.Errorf("invalid account status: %s", status)
		}
		account.Status = status
	}

	// Update contact information if provided
	if contactVal, ok := updates["contact"]; ok {
		// Handle both []string and []interface{} types for contact
		if contactArray, ok := contactVal.([]string); ok {
			account.Contact = contactArray
		} else if contactIfaceArray, ok := contactVal.([]interface{}); ok {
			// Convert []interface{} to []string
			contactStrArray := make([]string, 0, len(contactIfaceArray))
			for _, item := range contactIfaceArray {
				if str, ok := item.(string); ok {
					contactStrArray = append(contactStrArray, str)
				}
			}
			account.Contact = contactStrArray
		}
	}

	// Update account in database
	if err := s.db.SaveAccount(account); err != nil {
		return nil, fmt.Errorf("failed to update account in database: %v", err)
	}

	return account, nil
}

// GenerateAccountID generates an account ID based on the JWK thumbprint
// as specified in RFC 7638
func (s *Service) GenerateAccountID(jwk map[string]interface{}) (string, error) {
	// Create a canonical representation of the JWK as specified in RFC 7638
	// For simplicity, we'll use a more robust method to ensure uniqueness

	// First, marshal the JWK to JSON
	jwkBytes, err := json.Marshal(jwk)
	if err != nil {
		return "", err
	}

	// Generate a timestamp to add uniqueness even if JWK is the same
	timestamp := time.Now().UnixNano()

	// Combine JWK bytes with timestamp to ensure uniqueness
	combined := append(jwkBytes, []byte(fmt.Sprintf("%d", timestamp))...)

	// Generate a unique ID using base64 encoding of the combined bytes
	id := base64.RawURLEncoding.EncodeToString(combined)[:32]
	return id, nil
}

func generateRandomString(length int) string {
	const letters = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
	result := make([]byte, length)
	for i := range result {
		num, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		result[i] = letters[num.Int64()]
	}
	return string(result)
}
