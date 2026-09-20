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

// GetChallengeByID returns a challenge by its ID
func (s *Service) GetChallengeByID(id string) (*Challenge, error) {
	return s.db.GetChallengeByID(id)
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

	// If the challenge is already valid, return it. Some clients re-POST a
	// challenge after it has been validated (and skip mode validates eagerly).
	if challenge.Status == "valid" {
		return challenge, nil
	}

	// Only pending challenges can start validation.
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
		challenge.Error = map[string]interface{}{
			"type":   "urn:ietf:params:acme:error:rejectedIdentifier",
			"detail": err.Error(),
		}
		if saveErr := s.db.SaveChallenge(challenge); saveErr != nil {
			log.Printf("[ERROR] Failed to update challenge %s to invalid: %v", challengeID, saveErr)
			return
		}
		log.Printf("[ERROR] Challenge %s validation failed after retries: %v", challengeID, err)

		// Update authorization status to invalid
		if updateErr := s.updateAuthorizationStatus(challenge.OrderID, challenge.IdentifierIndex, true); updateErr != nil {
			log.Printf("[ERROR] Failed to update authorization status for failed challenge %s: %v", challengeID, updateErr)
		}
		return
	}

	// Update challenge status to valid
	challenge.Status = "valid"
	challenge.ValidatedAt = time.Now().Format(time.RFC3339)
	challenge.Error = nil // Clear error if successful
	if err := s.db.SaveChallenge(challenge); err != nil {
		log.Printf("[ERROR] Failed to update challenge %s to valid: %v", challengeID, err)
		return
	}

	log.Printf("Challenge %s validation completed successfully", challengeID)

	// Find the order associated with this challenge and check if all challenges are valid
	if err := s.checkAndUpdateOrderStatus(challenge.OrderID); err != nil {
		log.Printf("[ERROR] Failed to update order status for challenge %s: %v", challengeID, err)
	}

	// Update authorization status based on validation result
	if err := s.updateAuthorizationStatus(challenge.OrderID, challenge.IdentifierIndex, false); err != nil {
		log.Printf("[ERROR] Failed to update authorization status for challenge %s: %v", challengeID, err)
	}
}

// updateAuthorizationStatus updates the authorization status based on challenge results
func (s *Service) updateAuthorizationStatus(orderID string, identifierIndex int, validationFailed bool) error {
	// Get the order
	order, err := s.db.GetOrderByID(orderID)
	if err != nil || order == nil {
		return fmt.Errorf("failed to get order: %v", err)
	}

	// Get the identifier for this authorization
	if identifierIndex >= len(order.Identifiers) {
		return fmt.Errorf("identifier index %d out of range", identifierIndex)
	}
	identifier := order.Identifiers[identifierIndex]

	// Get all authorizations for this order
	authorizations, err := s.db.GetAuthorizationsByOrderID(orderID)
	if err != nil {
		return fmt.Errorf("failed to get authorizations: %v", err)
	}

	// Find the authorization for this identifier
	for _, authz := range authorizations {
		if authz.Identifier.Type == identifier.Type && authz.Identifier.Value == identifier.Value {
			// Get all challenges for this authorization
			allChallenges, err := s.db.GetChallengesByOrderID(orderID)
			if err != nil {
				return fmt.Errorf("failed to get challenges: %v", err)
			}

			// Filter challenges for this authorization
			var authzChallenges []*Challenge
			for _, ch := range allChallenges {
				if ch.IdentifierIndex == identifierIndex {
					authzChallenges = append(authzChallenges, ch)
				}
			}

			// Check challenge statuses
			hasValidChallenge := false
			hasInvalidChallenge := false
			for _, ch := range authzChallenges {
				if ch.Status == "valid" {
					hasValidChallenge = true
				}
				if ch.Status == "invalid" {
					hasInvalidChallenge = true
				}
			}

			// Update authorization status
			newStatus := authz.Status
			if hasValidChallenge {
				newStatus = "valid"
			} else if hasInvalidChallenge {
				newStatus = "invalid"
			}

			if newStatus != authz.Status {
				authz.Status = newStatus
				if err := s.db.SaveAuthorization(authz); err != nil {
					return fmt.Errorf("failed to save authorization: %v", err)
				}
				log.Printf("Authorization %s updated to %s", authz.ID, newStatus)
			}
			break
		}
	}

	return nil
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

	// Check that EVERY identifier in the order has at least one valid challenge.
	// Iterating over order.Identifiers (rather than over the challenges that
	// happen to exist) is required: challenges are created lazily, so an
	// identifier that was never attempted must not be treated as satisfied.
	allIdentifiersValid := true
	for identifierIndex := range order.Identifiers {
		identifierChallenges := challengesByIdentifier[identifierIndex]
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

	// Refuse to validate hosts that resolve to non-public addresses (SSRF protection).
	if err := validateChallengeHost(domain); err != nil {
		return err
	}

	// Construct the validation URL
	validationURL := fmt.Sprintf("http://%s/.well-known/acme-challenge/%s", domain, challenge.Token)

	// Make HTTP request to the validation URL with a bounded timeout.
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(validationURL)
	if err != nil {
		return fmt.Errorf("failed to fetch validation URL: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code %d fetching validation URL", resp.StatusCode)
	}

	// Read a bounded amount of the response body.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("failed to read response body: %v", err)
	}

	// Check if the response matches the expected key authorization
	expectedResponse := keyAuth
	actualResponse := string(body)
	trimmedResponse := strings.TrimSpace(actualResponse)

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

	// Calculate the DNS TXT record name. For wildcard identifiers the "*."
	// prefix is not part of the DNS name where the TXT record is published.
	recordName := strings.TrimPrefix(domain, "*.")
	recordName = fmt.Sprintf("_acme-challenge.%s", recordName)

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

// validateChallengeHost rejects challenge targets that resolve to non-public
// addresses (loopback, private, link-local, unspecified, multicast) to prevent
// the ACME server from being used as an SSRF proxy.
func validateChallengeHost(host string) error {
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("failed to resolve challenge host %s: %v", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("challenge host %s did not resolve to any address", host)
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return fmt.Errorf("refusing to validate non-public address %s for host %s", ip, host)
		}
	}
	return nil
}
