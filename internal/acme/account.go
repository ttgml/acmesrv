package acme

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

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

	// Keep the account ID (kid) stable per RFC 8555 Section 7.3.5 and update the
	// key in place, so the previous key can no longer be used to authenticate.
	account.Key = newJWKBytes

	if err := s.db.SaveAccount(account); err != nil {
		return fmt.Errorf("failed to update account key in database: %v", err)
	}

	return nil
}
