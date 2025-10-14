package acme

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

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

// GetChallengesByOrderID returns all challenges for an order
func (s *Service) GetChallengesByOrderID(orderID string) ([]*Challenge, error) {
	return s.db.GetChallengesByOrderID(orderID)
}

// GetChallengeByToken returns a challenge by its token
func (s *Service) GetChallengeByToken(token string) (*Challenge, error) {
	return s.db.GetChallengeByToken(token)
}

// ValidateChallenge validates a challenge asynchronously with retry logic
func (s *Service) ValidateChallenge(challengeID string) (*Challenge, error) {
	// Get challenge from database
	challenge, err := s.db.GetChallengeByID(challengeID)
	if err != nil || challenge == nil {
		return nil, errors.New("challenge not found")
	}

	// Check if challenge is in pending status
	if challenge.Status != "pending" {
		return nil, fmt.Errorf("challenge is not in pending status, current status: %s", challenge.Status)
	}

	// Update challenge status to processing
	challenge.Status = "processing"
	if err := s.db.SaveChallenge(challenge); err != nil {
		return nil, fmt.Errorf("failed to update challenge status: %v", err)
	}

	// Start asynchronous validation
	go s.performAsyncChallengeValidation(challengeID)

	// Return immediately with processing status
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

// performChallengeValidationWithRetry performs challenge validation with retry logic
func (s *Service) performChallengeValidationWithRetry(challenge *Challenge) error {
	const maxRetries = 5
	const initialDelay = 2 * time.Second
	const maxDelay = 60 * time.Second
	const totalTimeout = 5 * time.Minute

	startTime := time.Now()
	retryCount := 0

	for {
		// Check if we've exceeded total timeout
		if time.Since(startTime) > totalTimeout {
			return fmt.Errorf("challenge validation timed out after %v", totalTimeout)
		}

		// Perform validation
		err := s.performChallengeValidation(challenge)
		if err == nil {
			log.Printf("Challenge %s validation succeeded on attempt %d/%d", challenge.ID, retryCount+1, maxRetries)
			return nil
		}

		retryCount++
		log.Printf("Challenge %s validation attempt %d/%d failed: %v", challenge.ID, retryCount, maxRetries, err)

		// If we've reached max retries, return the error
		if retryCount >= maxRetries {
			return fmt.Errorf("challenge validation failed after %d attempts: %v", maxRetries, err)
		}

		// Calculate exponential backoff delay
		delay := initialDelay * time.Duration(1<<uint(retryCount-1))
		if delay > maxDelay {
			delay = maxDelay
		}

		log.Printf("Waiting %v before retrying challenge %s", delay, challenge.ID)
		time.Sleep(delay)
	}
}

// performAsyncChallengeValidation performs asynchronous challenge validation with retry logic
func (s *Service) performAsyncChallengeValidation(challengeID string) {
	// Get challenge from database
	challenge, err := s.db.GetChallengeByID(challengeID)
	if err != nil || challenge == nil {
		log.Printf("[ERROR] Challenge %s not found for async validation", challengeID)
		return
	}

	log.Printf("Starting asynchronous validation for challenge %s", challengeID)

	// Perform validation with retry logic
	if err := s.performChallengeValidationWithRetry(challenge); err != nil {
		// Update challenge status to invalid after all retries failed
		challenge.Status = "invalid"
		challenge.ValidatedAt = time.Now().Format(time.RFC3339)
		if saveErr := s.db.SaveChallenge(challenge); saveErr != nil {
			log.Printf("[ERROR] Failed to update challenge %s to invalid: %v", challengeID, saveErr)
			return
		}
		log.Printf("[ERROR] Challenge %s validation failed after retries: %v", challengeID, err)
		return
	}

	// Update challenge status to valid
	challenge.Status = "valid"
	challenge.ValidatedAt = time.Now().Format(time.RFC3339)
	if err := s.db.SaveChallenge(challenge); err != nil {
		log.Printf("[ERROR] Failed to update challenge %s to valid: %v", challengeID, err)
		return
	}

	log.Printf("Challenge %s validation completed successfully", challengeID)

	// Find the order associated with this challenge and check if all challenges are valid
	if err := s.checkAndUpdateOrderStatus(challenge.OrderID); err != nil {
		log.Printf("[ERROR] Failed to update order status for challenge %s: %v", challengeID, err)
	}
}

// checkAndUpdateOrderStatus checks if all challenges for an order are valid and updates order status
func (s *Service) checkAndUpdateOrderStatus(orderID string) error {
	// Find the order associated with this challenge
	order, err := s.db.GetOrderByID(orderID)
	if err != nil || order == nil {
		return errors.New("order not found")
	}

	// Check if all challenges for this order are valid
	allChallenges, err := s.db.GetChallengesByOrderID(orderID)
	if err != nil {
		return fmt.Errorf("failed to get challenges: %v", err)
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
			return fmt.Errorf("failed to update order status: %v", err)
		}
	} else if !allIdentifiersValid {
		log.Printf("Not all identifiers have valid challenges yet, order %s remains pending", order.ID)
	} else {
		log.Printf("Order %s is already ready", order.ID)
	}

	return nil
}

// validateHTTP01Challenge validates an HTTP-01 challenge
func (s *Service) validateHTTP01Challenge(challenge *Challenge) error {
	if s.skipHTTP01 {
		log.Printf("HTTP-01 validation skipped for challenge %s", challenge.ID)
		return nil // Skip validation if configured
	}

	log.Printf("Performing HTTP-01 validation attempt for challenge %s", challenge.ID)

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

	// Debug: 详细分析响应内容
	log.Printf("Expected response: %s (length: %d)", expectedResponse, len(expectedResponse))
	log.Printf("Actual response: %s (length: %d)", actualResponse, len(actualResponse))
	
	// Debug: 检查空白字符
	log.Printf("Expected response bytes: %v", []byte(expectedResponse))
	log.Printf("Actual response bytes: %v", []byte(actualResponse))
	
	// 清理响应内容（移除前后空白字符）
	trimmedResponse := strings.TrimSpace(actualResponse)
	if trimmedResponse != actualResponse {
		log.Printf("Response contained whitespace, trimmed: %s (length: %d)", trimmedResponse, len(trimmedResponse))
	}

	// 比较时考虑清理后的响应
	if trimmedResponse != expectedResponse {
		return fmt.Errorf("key authorization mismatch: expected %s (length: %d), got %s (length: %d), trimmed: %s (length: %d)", 
			expectedResponse, len(expectedResponse), actualResponse, len(actualResponse), trimmedResponse, len(trimmedResponse))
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

	log.Printf("Performing DNS-01 validation attempt for challenge %s", challenge.ID)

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