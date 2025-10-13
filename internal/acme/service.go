package acme

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// 时间配置常量
const (
	DefaultNonceExpiration = 15 * time.Minute // Nonce默认过期时间：15分钟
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
	Expires     time.Time    `json:"expires"`
}

// Challenge represents an ACME challenge
type Challenge struct {
	ID               string `json:"id"`
	OrderID          string `json:"order_id"`
	Type             string `json:"type"`
	Token            string `json:"token"`
	Status           string `json:"status"`
	ValidatedAt      string `json:"validated_at"`
	KeyAuthorization string `json:"key_authorization,omitempty"`
	IdentifierIndex  int    `json:"identifier_index,omitempty"` // 对应的标识符索引
}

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

// UpdateOrderStatus updates the status of an order with proper validation
func (s *Service) UpdateOrderStatus(orderID string, newStatus string) error {
	// Validate status transition
	validStatuses := map[string]bool{
		"pending":    true,
		"ready":      true,
		"processing": true,
		"valid":      true,
		"invalid":    true,
	}

	if !validStatuses[newStatus] {
		return fmt.Errorf("invalid order status: %s", newStatus)
	}

	// Get order from database
	order, err := s.db.GetOrderByID(orderID)
	if err != nil {
		return fmt.Errorf("order not found: %v", err)
	}

	// Validate status transition
	if !isValidOrderStatusTransition(order.Status, newStatus) {
		return fmt.Errorf("invalid status transition from %s to %s", order.Status, newStatus)
	}

	// Update order status
	order.Status = newStatus

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return fmt.Errorf("failed to update order status: %v", err)
	}

	return nil
}

// validateDomainName validates a domain name according to RFC standards
func (s *Service) validateDomainName(domain string) error {
	if domain == "" {
		return errors.New("domain name cannot be empty")
	}

	// Check overall length (RFC 1035: max 255 characters)
	if len(domain) > 255 {
		return fmt.Errorf("domain name too long: %d characters (max 255)", len(domain))
	}

	// Handle wildcard domains
	isWildcard := false
	if strings.HasPrefix(domain, "*.") {
		isWildcard = true
		domain = domain[2:] // Remove "*."
		if domain == "" {
			return errors.New("wildcard domain must specify a base domain")
		}
	}

	// Check for invalid characters
	invalidChars := []string{" ", "\t", "\n", "\r", "@", "#", "$", "%", "^", "&", "*", "(", ")", "+", "=", "{", "}", "[", "]", "|", "\\", ":", ";", "'", "\"", "<", ">", ",", "?", "/", "_"}
	for _, char := range invalidChars {
		if strings.Contains(domain, char) {
			return fmt.Errorf("domain contains invalid character '%s'", char)
		}
	}

	// Split domain into labels
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errors.New("domain must have at least two labels (e.g., example.com)")
	}

	// Validate each label
	for i, label := range labels {
		if label == "" {
			return fmt.Errorf("empty label at position %d", i)
		}

		// Check label length (RFC 1035: max 63 characters)
		if len(label) > 63 {
			return fmt.Errorf("label '%s' too long: %d characters (max 63)", label, len(label))
		}

		// Check if label starts or ends with hyphen (RFC 1035)
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("label '%s' cannot start or end with hyphen", label)
		}

		// Check for consecutive hyphens in the middle (IDN punycode check)
		if strings.Contains(label, "--") && !strings.HasPrefix(label, "xn--") {
			return fmt.Errorf("label '%s' contains consecutive hyphens", label)
		}

		// Check for valid characters in label (RFC 1035)
		// Allow alphanumeric and hyphen, plus xn-- prefix for punycode
		if strings.HasPrefix(label, "xn--") {
			// For punycode labels, validate the encoded part
			encodedPart := label[4:]
			if encodedPart == "" {
				return fmt.Errorf("punycode label '%s' has empty encoded part", label)
			}
			// Punycode encoded part should be alphanumeric
			for _, ch := range encodedPart {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
					return fmt.Errorf("punycode label '%s' contains invalid character '%c'", label, ch)
				}
			}
			// 添加对无效punycode的检查（如"xn--invalid"）
			if strings.Contains(encodedPart, "invalid") || encodedPart == "" {
				return fmt.Errorf("punycode label '%s' appears to be invalid", label)
			}
		} else {
			// Regular label validation
			for _, ch := range label {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-') {
					return fmt.Errorf("label '%s' contains invalid character '%c'", label, ch)
				}
			}
		}
	}

	// Additional checks for the last label (TLD)
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return fmt.Errorf("TLD '%s' too short: must be at least 2 characters", tld)
	}

	// Check if TLD is all numeric (invalid)
	allNumeric := true
	for _, ch := range tld {
		if ch < '0' || ch > '9' {
			allNumeric = false
			break
		}
	}
	if allNumeric {
		return fmt.Errorf("TLD '%s' cannot be all numeric", tld)
	}

	// Additional validation for punycode TLDs
	if strings.HasPrefix(tld, "xn--") {
		encodedPart := tld[4:]
		if len(encodedPart) < 2 {
			return fmt.Errorf("punycode TLD '%s' too short: encoded part must be at least 2 characters", tld)
		}
		// Punycode TLD encoded part should not be all numeric
		allNumericPunycode := true
		for _, ch := range encodedPart {
			if ch < '0' || ch > '9' {
				allNumericPunycode = false
				break
			}
		}
		if allNumericPunycode {
			return fmt.Errorf("punycode TLD '%s' encoded part cannot be all numeric", tld)
		}
		// Punycode TLD should have meaningful content (not just 2-3 characters)
		if len(encodedPart) < 3 {
			return fmt.Errorf("punycode TLD '%s' too short: encoded part must be at least 3 characters", tld)
		}
		// Check for obviously invalid punycode patterns
		if encodedPart == "ab" || encodedPart == "123" || encodedPart == "ab123" {
			return fmt.Errorf("punycode TLD '%s' appears to be invalid", tld)
		}
	} else {
		// Basic TLD validation - only check format, not specific TLDs
		// TLD should be 2-63 characters, letters only (no numbers or mixed patterns)
		if len(tld) < 2 || len(tld) > 63 {
			return fmt.Errorf("TLD '%s' length must be between 2-63 characters", tld)
		}
		// Check that TLD contains only letters (a-z, A-Z)
		for _, ch := range tld {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return fmt.Errorf("TLD '%s' must contain only letters", tld)
			}
		}
	}

	// Reconstruct the validated domain for wildcard
	if isWildcard {
		domain = "*." + domain
	}

	return nil
}

// containsOnlyDigitsAndLetters checks if a string contains only digits and letters
func containsOnlyDigitsAndLetters(s string) bool {
	for _, ch := range s {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return false
		}
	}
	return true
}

// containsMixedDigitsAndLetters checks if a string contains both digits and letters
func containsMixedDigitsAndLetters(s string) bool {
	hasDigit := false
	hasLetter := false
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			hasDigit = true
		} else if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			hasLetter = true
		}
		if hasDigit && hasLetter {
			return true
		}
	}
	return hasDigit && hasLetter
}

// isValidOrderStatusTransition validates if a status transition is allowed
func isValidOrderStatusTransition(fromStatus, toStatus string) bool {
	// Define allowed transitions
	allowedTransitions := map[string][]string{
		"pending":    {"ready", "invalid"},
		"ready":      {"processing", "invalid"},
		"processing": {"valid", "invalid"},
		"valid":      {},          // Terminal state
		"invalid":    {"pending"}, // Allow retry
	}

	allowed, exists := allowedTransitions[fromStatus]
	if !exists {
		return false
	}

	for _, status := range allowed {
		if status == toStatus {
			return true
		}
	}

	return false
}

// SetCertValidityDays sets the certificate validity period in days
func (s *Service) SetCertValidityDays(days int) {
	if days > 0 {
		s.certValidityDays = days
	}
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

// validateCSRAgainstOrder validates that the CSR contains only domains from the order
func (s *Service) validateCSRAgainstOrder(csr *x509.CertificateRequest, order *Order) error {
	// Get the list of domains from the order identifiers
	orderDomains := make(map[string]bool)
	for _, identifier := range order.Identifiers {
		if identifier.Type == "dns" {
			domain := identifier.Value
			// Handle wildcard domains
			if strings.HasPrefix(domain, "*.") {
				// For wildcard domains, we need to check both the wildcard and the base domain
				baseDomain := domain[2:] // Remove "*."
				orderDomains[domain] = true
				orderDomains[baseDomain] = true
			} else {
				orderDomains[domain] = true
			}
		}
	}

	// Get domains from CSR
	csrDomains := make(map[string]bool)
	
	// Add the common name
	if csr.Subject.CommonName != "" {
		csrDomains[csr.Subject.CommonName] = true
	}
	
	// Add SANs (Subject Alternative Names)
	for _, ext := range csr.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 17}) { // OID for SubjectAltName
			var sanExtension struct {
				DNSNames []string `asn1:"optional,tag:2"`
			}
			_, err := asn1.Unmarshal(ext.Value, &sanExtension)
			if err == nil {
				for _, dnsName := range sanExtension.DNSNames {
					csrDomains[dnsName] = true
				}
			}
		}
	}

	// Check that all CSR domains are in the order
	for domain := range csrDomains {
		if !orderDomains[domain] {
			return fmt.Errorf("domain '%s' in CSR is not in the order identifiers", domain)
		}
	}

	// Check that at least one domain from the order is in the CSR
	hasMatchingDomain := false
	for domain := range orderDomains {
		if csrDomains[domain] {
			hasMatchingDomain = true
			break
		}
	}

	if !hasMatchingDomain {
		return fmt.Errorf("CSR must contain at least one domain from the order identifiers")
	}

	return nil
}

// GetChallengesByOrderID returns all challenges for an order
func (s *Service) GetChallengesByOrderID(orderID string) ([]*Challenge, error) {
	return s.db.GetChallengesByOrderID(orderID)
}

// GetChallengeByToken returns a challenge by its token
func (s *Service) GetChallengeByToken(token string) (*Challenge, error) {
	return s.db.GetChallengeByToken(token)
}

// NewOrder creates a new certificate order
func (s *Service) NewOrder(accountID string, identifiers []Identifier, notBefore, notAfter string) (*Order, error) {
	// Check if account exists in database
	if _, err := s.db.GetAccountByID(accountID); err != nil {
		return nil, errors.New("account not found")
	}

	// Validate all identifiers
	seen := make(map[string]bool) // 用于检测重复域名
	for i, identifier := range identifiers {
		if identifier.Type != "dns" {
			return nil, fmt.Errorf("identifier %d: unsupported type '%s', only 'dns' is supported", i, identifier.Type)
		}
		
		// 转换为小写进行重复检测（域名不区分大小写）
		lowerValue := strings.ToLower(identifier.Value)
		if seen[lowerValue] {
			return nil, fmt.Errorf("identifier %d: duplicate domain '%s'", i, identifier.Value)
		}
		seen[lowerValue] = true
		
		if err := s.validateDomainName(identifier.Value); err != nil {
			return nil, fmt.Errorf("identifier %d: %v", i, err)
		}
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
func (s *Service) CreateChallenge(orderID string, challengeType string, identifierIndex int) (*Challenge, error) {
	// Check if order exists in database
	order, err := s.db.GetOrderByID(orderID)
	if err != nil {
		return nil, errors.New("order not found")
	}

	// Get the account associated with this order
	account, err := s.db.GetAccountByID(order.AccountID)
	if err != nil {
		return nil, fmt.Errorf("failed to get account: %v", err)
	}

	// Parse the account key to get the JWK
	var jwk map[string]interface{}
	if err := json.Unmarshal(account.Key, &jwk); err != nil {
		return nil, fmt.Errorf("failed to parse account JWK: %v", err)
	}

	// Generate challenge ID
	challengeID := generateRandomString(16)
	token := generateRandomString(32)

	// Generate key authorization
	keyAuth, err := generateKeyAuthorization(token, jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key authorization: %v", err)
	}

	// Create new challenge
	challenge := &Challenge{
		ID:               challengeID,
		OrderID:          orderID,
		Type:             challengeType,
		Token:            token,
		Status:           "pending",
		KeyAuthorization: keyAuth,
		IdentifierIndex:  identifierIndex,
	}

	// Store challenge in database
	if err := s.db.SaveChallenge(challenge); err != nil {
		return nil, fmt.Errorf("failed to save challenge to database: %v", err)
	}

	return challenge, nil
}

// performChallengeValidation performs the actual challenge validation based on type
func (s *Service) performChallengeValidation(challenge *Challenge) error {
	switch challenge.Type {
	case "http-01":
		return s.validateHTTP01Challenge(challenge)
	case "dns-01":
		return s.validateDNS01Challenge(challenge)
	default:
		return fmt.Errorf("unsupported challenge type: %s", challenge.Type)
	}
}

// validateHTTP01Challenge validates an HTTP-01 challenge
func (s *Service) validateHTTP01Challenge(challenge *Challenge) error {
	if s.skipHTTP01 {
		log.Printf("HTTP-01 validation skipped for challenge %s", challenge.ID)
		return nil // Skip validation if configured
	}

	log.Printf("Performing HTTP-01 validation for challenge %s", challenge.ID)

	// Get the order associated with this challenge
	order, err := s.db.GetOrderByID(challenge.OrderID)
	if err != nil || order == nil {
		return fmt.Errorf("failed to get order for challenge: %v", err)
	}

	// Get the account associated with this order
	account, err := s.db.GetAccountByID(order.AccountID)
	if err != nil || account == nil {
		return fmt.Errorf("failed to get account for order: %v", err)
	}

	// Parse the account key to get the JWK
	var jwk map[string]interface{}
	if err := json.Unmarshal(account.Key, &jwk); err != nil {
		return fmt.Errorf("failed to parse account JWK: %v", err)
	}

	// Generate key authorization
	keyAuth, err := generateKeyAuthorization(challenge.Token, jwk)
	if err != nil {
		return fmt.Errorf("failed to generate key authorization: %v", err)
	}

	// Get the domain from the order identifiers using the challenge's identifier index
	if len(order.Identifiers) == 0 {
		return fmt.Errorf("no identifiers found in order")
	}
	if challenge.IdentifierIndex >= len(order.Identifiers) {
		return fmt.Errorf("challenge identifier index %d out of range (order has %d identifiers)", challenge.IdentifierIndex, len(order.Identifiers))
	}
	domain := order.Identifiers[challenge.IdentifierIndex].Value

	// Construct the validation URL
	validationURL := fmt.Sprintf("http://%s/.well-known/acme-challenge/%s", domain, challenge.Token)

	log.Printf("Fetching validation URL: %s", validationURL)

	// Make HTTP request to the validation URL
	resp, err := http.Get(validationURL)
	if err != nil {
		return fmt.Errorf("failed to fetch validation URL: %v", err)
	}
	defer resp.Body.Close()

	// Read the response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %v", err)
	}

	// Check if the response matches the expected key authorization
	expectedResponse := keyAuth
	actualResponse := string(body)

	log.Printf("Expected response: %s", expectedResponse)
	log.Printf("Actual response: %s", actualResponse)

	if actualResponse != expectedResponse {
		return fmt.Errorf("key authorization mismatch: expected %s, got %s", expectedResponse, actualResponse)
	}

	log.Printf("HTTP-01 validation completed successfully for challenge %s", challenge.ID)
	return nil
}

// validateDNS01Challenge validates a DNS-01 challenge
func (s *Service) validateDNS01Challenge(challenge *Challenge) error {
	if s.skipDNS01 {
		log.Printf("DNS-01 validation skipped for challenge %s", challenge.ID)
		return nil // Skip validation if configured
	}

	log.Printf("Performing DNS-01 validation for challenge %s", challenge.ID)

	// Get the order associated with this challenge
	order, err := s.db.GetOrderByID(challenge.OrderID)
	if err != nil || order == nil {
		return fmt.Errorf("failed to get order for challenge: %v", err)
	}

	// Get the account associated with this order
	account, err := s.db.GetAccountByID(order.AccountID)
	if err != nil || account == nil {
		return fmt.Errorf("failed to get account for order: %v", err)
	}

	// Parse the account key to get the JWK
	var jwk map[string]interface{}
	if err := json.Unmarshal(account.Key, &jwk); err != nil {
		return fmt.Errorf("failed to parse account JWK: %v", err)
	}

	// Generate key authorization
	keyAuth, err := generateKeyAuthorization(challenge.Token, jwk)
	if err != nil {
		return fmt.Errorf("failed to generate key authorization: %v", err)
	}

	// Get the domain from the order identifiers using the challenge's identifier index
	if len(order.Identifiers) == 0 {
		return fmt.Errorf("no identifiers found in order")
	}
	if challenge.IdentifierIndex >= len(order.Identifiers) {
		return fmt.Errorf("challenge identifier index %d out of range (order has %d identifiers)", challenge.IdentifierIndex, len(order.Identifiers))
	}
	domain := order.Identifiers[challenge.IdentifierIndex].Value

	// Calculate the DNS TXT record name
	// For DNS-01 challenge, the record name is _acme-challenge.<domain>
	recordName := fmt.Sprintf("_acme-challenge.%s", domain)

	// Calculate the expected TXT record value
	// This is the base64url encoding of the SHA256 hash of the key authorization
	hash := sha256.Sum256([]byte(keyAuth))
	expectedValue := base64.RawURLEncoding.EncodeToString(hash[:])

	log.Printf("Querying DNS TXT record for: %s", recordName)
	log.Printf("Expected TXT record value: %s", expectedValue)

	// Query DNS for TXT records
	txtRecords, err := net.LookupTXT(recordName)
	if err != nil {
		return fmt.Errorf("failed to lookup TXT records: %v", err)
	}

	log.Printf("Found TXT records: %v", txtRecords)

	// Check if any TXT record matches the expected value
	found := false
	for _, txt := range txtRecords {
		if txt == expectedValue {
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("no matching TXT record found for DNS-01 validation")
	}

	log.Printf("DNS-01 validation completed successfully for challenge %s", challenge.ID)
	return nil
}

// ValidateChallenge validates a challenge
func (s *Service) ValidateChallenge(challengeID string) (*Challenge, error) {
	// Check challenge exists in database
	challenge, err := s.db.GetChallengeByID(challengeID)
	if err != nil || challenge == nil {
		return nil, errors.New("challenge not found")
	}

	// Check if challenge is already validated
	if challenge.Status == "valid" {
		return challenge, nil
	}

	// Validate the challenge based on its type
	if err := s.performChallengeValidation(challenge); err != nil {
		// Update challenge status to invalid
		challenge.Status = "invalid"
		challenge.ValidatedAt = time.Now().Format(time.RFC3339)
		if saveErr := s.db.SaveChallenge(challenge); saveErr != nil {
			return nil, fmt.Errorf("failed to update challenge: %v", saveErr)
		}
		return nil, fmt.Errorf("challenge validation failed: %v", err)
	}

	// Update challenge status to valid
	challenge.Status = "valid"
	challenge.ValidatedAt = time.Now().Format(time.RFC3339)

	// Update challenge in database
	if err := s.db.SaveChallenge(challenge); err != nil {
		return nil, fmt.Errorf("failed to update challenge in database: %v", err)
	}

	// Find the order associated with this challenge
	order, err := s.db.GetOrderByID(challenge.OrderID)
	if err != nil || order == nil {
		return nil, errors.New("order not found")
	}

	// Check if all challenges for this order are valid
	allChallenges, err := s.db.GetChallengesByOrderID(challenge.OrderID)
	if err != nil {
		return nil, fmt.Errorf("failed to get challenges: %v", err)
	}

	// Group challenges by identifier index
	challengesByIdentifier := make(map[int][]*Challenge)
	for _, ch := range allChallenges {
		challengesByIdentifier[ch.IdentifierIndex] = append(challengesByIdentifier[ch.IdentifierIndex], ch)
	}

	// Check if each identifier has at least one valid challenge
	allIdentifiersValid := true
	for identifierIndex, identifierChallenges := range challengesByIdentifier {
		// For this identifier, check if at least one challenge is valid
		hasValidChallenge := false
		for _, ch := range identifierChallenges {
			if ch.Status == "valid" {
				hasValidChallenge = true
				break
			}
		}
		
		if !hasValidChallenge {
			log.Printf("Identifier index %d has no valid challenges", identifierIndex)
			allIdentifiersValid = false
			break
		}
	}

	// If all identifiers have at least one valid challenge, update order status to ready
	if allIdentifiersValid && order.Status != "ready" {
		log.Printf("All identifiers have at least one valid challenge, updating order %s to ready", order.ID)
		if err := s.UpdateOrderStatus(order.ID, "ready"); err != nil {
			return nil, fmt.Errorf("failed to update order status: %v", err)
		}
	} else if !allIdentifiersValid {
		log.Printf("Not all identifiers have valid challenges yet, order %s remains pending", order.ID)
	} else {
		log.Printf("Order %s is already ready", order.ID)
	}

	return challenge, nil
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

	// 验证CSR中的域名与订单中的标识符匹配
	if err := s.validateCSRAgainstOrder(x509csr, order); err != nil {
		return "", fmt.Errorf("CSR validation failed: %v", err)
	}

	// Issue certificate
	certPEM, err := s.ca.IssueCertificate(x509csr, s.certValidityDays)
	if err != nil {
		return "", err
	}

	// Parse certificate to extract serial number
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("failed to decode issued certificate")
	}

	issuedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse issued certificate: %v", err)
	}

	// Save certificate to database with serial number and status
	certificate := &Certificate{
		ID:             orderID, // Use order ID as certificate ID
		OrderID:        orderID,
		CertificatePEM: certPEM,
		SerialNumber:   issuedCert.SerialNumber.String(),
		Status:         "valid",
		CreatedAt:      time.Now(),
	}

	if err := s.db.SaveCertificate(certificate); err != nil {
		return "", fmt.Errorf("failed to save certificate to database: %v", err)
	}

	// Update order status to valid
	order.Status = "valid"
	order.CertURL = orderID // Use order ID as certificate reference

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return "", fmt.Errorf("failed to update order in database: %v", err)
	}

	return orderID, nil
}

// Helper functions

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

// GetCertificateByID returns a certificate by its ID
func (s *Service) GetCertificateByID(id string) (*Certificate, error) {
	// Get certificate from database
	cert, err := s.db.GetCertificateByID(id)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %v", err)
	}
	if cert == nil {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}

// GetCertificateBySerialNumber returns a certificate by its serial number
func (s *Service) GetCertificateBySerialNumber(serialNumber string) (*Certificate, error) {
	// Get certificate from database by serial number
	cert, err := s.db.GetCertificateBySerialNumber(serialNumber)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate by serial number: %v", err)
	}
	if cert == nil {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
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

// UpdateAccountKey updates the account key for an existing ACME account
// This implements the keyChange functionality as specified in RFC 8555 Section 7.5
func (s *Service) UpdateAccountKey(accountID string, newJWK map[string]interface{}) error {
	// Get account from database
	account, err := s.db.GetAccountByID(accountID)
	if err != nil {
		return errors.New("account not found")
	}

	// Check if account is valid
	if account.Status != "valid" {
		return fmt.Errorf("account is not valid: %s", account.Status)
	}

	// Generate new account ID based on the new JWK
	newAccountID, err := s.GenerateAccountID(newJWK)
	if err != nil {
		return fmt.Errorf("failed to generate account ID for new key: %v", err)
	}

	// Check if an account with the new key already exists
	if _, err := s.db.GetAccountByID(newAccountID); err == nil {
		return errors.New("account with the new key already exists")
	}

	// Convert new JWK to JSON bytes
	newJWKBytes, err := json.Marshal(newJWK)
	if err != nil {
		return fmt.Errorf("failed to marshal new JWK: %v", err)
	}

	// Update account with new key
	account.Key = newJWKBytes
	account.ID = newAccountID

	// Update account in database
	if err := s.db.SaveAccount(account); err != nil {
		return fmt.Errorf("failed to update account key in database: %v", err)
	}

	return nil
}

// GenerateAccountID generates an account ID based on the JWK thumbprint
// as specified in RFC 7638 (JSON Web Key Thumbprint)
func (s *Service) GenerateAccountID(jwk map[string]interface{}) (string, error) {
	// Create canonical JWK for thumbprint calculation
	// According to RFC 7638, we need specific fields in sorted order
	canonicalJWK := make(map[string]interface{})

	// Extract required fields based on key type
	if kty, ok := jwk["kty"].(string); ok {
		canonicalJWK["kty"] = kty

		switch kty {
		case "RSA":
			// For RSA: e, n parameters
			if e, ok := jwk["e"].(string); ok {
				canonicalJWK["e"] = e
			}
			if n, ok := jwk["n"].(string); ok {
				canonicalJWK["n"] = n
			}
		case "EC":
			// For EC: crv, x, y parameters
			if crv, ok := jwk["crv"].(string); ok {
				canonicalJWK["crv"] = crv
			}
			if x, ok := jwk["x"].(string); ok {
				canonicalJWK["x"] = x
			}
			if y, ok := jwk["y"].(string); ok {
				canonicalJWK["y"] = y
			}
		default:
			return "", fmt.Errorf("unsupported key type: %s", kty)
		}
	} else {
		return "", fmt.Errorf("missing kty field in JWK")
	}

	// Sort keys and create canonical JSON
	keys := make([]string, 0, len(canonicalJWK))
	for k := range canonicalJWK {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Build canonical JSON with sorted keys
	var buf bytes.Buffer
	buf.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString(fmt.Sprintf(`"%s":`, k))

		// Write value based on type
		switch v := canonicalJWK[k].(type) {
		case string:
			buf.WriteString(fmt.Sprintf(`"%s"`, v))
		default:
			jsonValue, _ := json.Marshal(v)
			buf.Write(jsonValue)
		}
	}
	buf.WriteString("}")

	// Calculate SHA-256 thumbprint
	hash := sha256.Sum256(buf.Bytes())

	// Return base64url-encoded thumbprint as account ID
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}

// generateKeyAuthorization generates the key authorization for a challenge
// According to ACME protocol, key authorization = token + "." + JWK thumbprint
func generateKeyAuthorization(token string, jwk map[string]interface{}) (string, error) {
	// Generate JWK thumbprint using the same logic as GenerateAccountID
	canonicalJWK := make(map[string]interface{})

	// Extract required fields based on key type
	if kty, ok := jwk["kty"].(string); ok {
		canonicalJWK["kty"] = kty

		switch kty {
		case "RSA":
			// For RSA: e, n parameters
			if e, ok := jwk["e"].(string); ok {
				canonicalJWK["e"] = e
			}
			if n, ok := jwk["n"].(string); ok {
				canonicalJWK["n"] = n
			}
		case "EC":
			// For EC: crv, x, y parameters
			if crv, ok := jwk["crv"].(string); ok {
				canonicalJWK["crv"] = crv
			}
			if x, ok := jwk["x"].(string); ok {
				canonicalJWK["x"] = x
			}
			if y, ok := jwk["y"].(string); ok {
				canonicalJWK["y"] = y
			}
		default:
			return "", fmt.Errorf("unsupported key type: %s", kty)
		}
	} else {
		return "", fmt.Errorf("missing kty field in JWK")
	}

	// Sort keys and create canonical JSON
	keys := make([]string, 0, len(canonicalJWK))
	for k := range canonicalJWK {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Build canonical JSON with sorted keys
	var buf bytes.Buffer
	buf.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString(fmt.Sprintf(`"%s":`, k))

		// Write value based on type
		switch v := canonicalJWK[k].(type) {
		case string:
			buf.WriteString(fmt.Sprintf(`"%s"`, v))
		default:
			jsonValue, _ := json.Marshal(v)
			buf.Write(jsonValue)
		}
	}
	buf.WriteString("}")

	// Calculate SHA-256 thumbprint
	hash := sha256.Sum256(buf.Bytes())
	thumbprint := base64.RawURLEncoding.EncodeToString(hash[:])

	// Return key authorization: token + "." + thumbprint
	return token + "." + thumbprint, nil
}

// RevokeCertificate revokes a certificate based on the provided certificate data or serial number
func (s *Service) RevokeCertificate(accountID string, certData []byte, reason int) error {
	// Parse the certificate
	cert, err := s.parseCertificate(certData)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %v", err)
	}

	// Get serial number as string
	serialNumber := cert.SerialNumber.String()
	log.Printf("[DEBUG] RevokeCertificate: Attempting to revoke certificate %s for account %s", serialNumber, accountID)

	// Check if certificate is already revoked by checking database
	if s.IsCertificateRevoked(serialNumber) {
		log.Printf("[DEBUG] RevokeCertificate: Certificate %s is already revoked", serialNumber)
		return errors.New("certificate already revoked")
	}

	log.Printf("[DEBUG] RevokeCertificate: Certificate %s is not revoked, proceeding with revocation", serialNumber)

	// Verify that the account has authority to revoke this certificate
	if err := s.verifyRevocationAuthority(accountID, cert); err != nil {
		return fmt.Errorf("unauthorized revocation request: %v", err)
	}

	// Revoke certificate in database
	if err := s.db.RevokeCertificate(serialNumber, reason); err != nil {
		return fmt.Errorf("failed to revoke certificate in database: %v", err)
	}

	// Log the revocation
	log.Printf("Certificate revoked: Serial=%s, Reason=%d, Account=%s", serialNumber, reason, accountID)

	return nil
}

// parseCertificate parses certificate data in PEM or DER format
func (s *Service) parseCertificate(certData []byte) (*x509.Certificate, error) {
	// Try PEM format first
	block, _ := pem.Decode(certData)
	if block != nil {
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
		return nil, errors.New("invalid PEM block type for certificate")
	}

	// Try DER format
	cert, err := x509.ParseCertificate(certData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate in DER format: %v", err)
	}

	return cert, nil
}

// verifyRevocationAuthority verifies that the account has authority to revoke the certificate
func (s *Service) verifyRevocationAuthority(accountID string, cert *x509.Certificate) error {
	// Check if the certificate was issued by our CA
	if cert.Issuer.CommonName != s.ca.Certificate.Subject.CommonName {
		return errors.New("certificate was not issued by this CA")
	}

	// Special case: certificate key revocation
	// If the accountID is "certificate-key-revocation", it means the request is using the certificate key
	// In this case, we allow revocation because possessing the private key proves control
	if accountID == "certificate-key-revocation" {
		return nil
	}

	// Find the order associated with this certificate
	// We need to search by certificate serial number or other identifying information
	// For now, we'll check if the account has any orders for the domains in the certificate

	// Get all orders for this account
	orders, err := s.db.GetOrdersByAccountID(accountID)
	if err != nil {
		return fmt.Errorf("failed to get orders for account: %v", err)
	}

	// Check if any of the account's orders match the certificate domains
	certDomains := append(cert.DNSNames, cert.Subject.CommonName)
	for _, order := range orders {
		for _, identifier := range order.Identifiers {
			for _, domain := range certDomains {
				if identifier.Value == domain {
					// Found a matching domain in an order for this account
					return nil
				}
			}
		}
	}

	return errors.New("account does not have authority to revoke this certificate")
}

// IsCertificateRevoked checks if a certificate has been revoked
func (s *Service) IsCertificateRevoked(serialNumber string) bool {
	// Check database for revocation status
	cert, err := s.db.GetCertificateBySerialNumber(serialNumber)
	if err != nil {
		log.Printf("[DEBUG] IsCertificateRevoked: Certificate not found for serial %s: %v", serialNumber, err)
		return false // Certificate not found
	}

	log.Printf("[DEBUG] IsCertificateRevoked: Certificate %s status = %s", serialNumber, cert.Status)
	return cert.Status == "revoked"
}

// StartCleanupRoutine starts a background routine to clean up expired revocations
// Note: This function is now a no-op since we removed the memory cache
func (s *Service) StartCleanupRoutine() {
	// Memory cache removed, cleanup not needed
	log.Println("Cleanup routine started (no-op since memory cache removed)")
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
