package handlers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
)

// KeyChangeRequest represents the key change request payload
type KeyChangeRequest struct {
	Account string                 `json:"account"`
	OldKey  map[string]interface{} `json:"oldKey"`
	NewKey  map[string]interface{} `json:"newKey"`
}

// HandleKeyChange handles the ACME key change endpoint
func (h *HandlerGroup) HandleKeyChange(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Extract account ID from JWS (using old key)
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Get payload
	payload, ok := jws["payload"].(map[string]interface{})
	if !ok {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid payload format")
		return
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] Key change request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Account ID (old): %s", accountID)
		payloadJSON, _ := json.MarshalIndent(payload, "", "  ")
		log.Printf("[DEBUG] JWS payload: %s", string(payloadJSON))
	}

	// Parse key change request
	keyChangeReq, err := h.parseKeyChangeRequest(payload)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Validate that the old key in the payload matches the key used to sign the JWS
	if err := h.validateKeyMatch(accountID, keyChangeReq.OldKey); err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Validate the new key
	if err := h.validateJWK(keyChangeReq.NewKey); err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Check that old and new keys are different
	if err := h.validateKeysAreDifferent(keyChangeReq.OldKey, keyChangeReq.NewKey); err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Update account key
	if err := h.Service.UpdateAccountKey(accountID, keyChangeReq.NewKey); err != nil {
		switch err.Error() {
		case "account not found":
			h.HandleError(w, r, http.StatusNotFound, "Account not found")
		case "account is not valid":
			h.HandleError(w, r, http.StatusBadRequest, "Account is not valid")
		case "account with the new key already exists":
			h.HandleError(w, r, http.StatusBadRequest, "Account with the new key already exists")
		default:
			if h.Debug {
				log.Printf("[ERROR] Key change failed: %v", err)
			}
			h.HandleError(w, r, http.StatusInternalServerError, "Key change failed")
		}
		return
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	w.Header().Set("Replay-Nonce", nonce)

	// Return success response (200 OK)
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

// parseKeyChangeRequest parses the key change request from the payload
func (h *HandlerGroup) parseKeyChangeRequest(payload map[string]interface{}) (*KeyChangeRequest, error) {
	req := &KeyChangeRequest{}

	// Parse account field
	if account, ok := payload["account"].(string); ok {
		req.Account = account
	} else {
		return nil, errors.New("missing or invalid account field")
	}

	// Parse oldKey field
	if oldKey, ok := payload["oldKey"].(map[string]interface{}); ok {
		req.OldKey = oldKey
	} else {
		return nil, errors.New("missing or invalid oldKey field")
	}

	// Parse newKey field
	if newKey, ok := payload["newKey"].(map[string]interface{}); ok {
		req.NewKey = newKey
	} else {
		return nil, errors.New("missing or invalid newKey field")
	}

	return req, nil
}

// validateKeyMatch validates that the provided key matches the account's current key
func (h *HandlerGroup) validateKeyMatch(accountID string, providedKey map[string]interface{}) error {
	// Get account from service
	account, err := h.Service.GetAccountByID(accountID)
	if err != nil {
		return fmt.Errorf("account not found: %v", err)
	}

	// Parse account's current key
	var currentKey map[string]interface{}
	if err := json.Unmarshal(account.Key, &currentKey); err != nil {
		return fmt.Errorf("failed to parse account key: %v", err)
	}

	// Compare the keys by generating thumbprints for both
	providedThumbprint, err := h.generateJWKThumbprint(providedKey)
	if err != nil {
		return fmt.Errorf("failed to generate thumbprint for provided key: %v", err)
	}

	currentThumbprint, err := h.generateJWKThumbprint(currentKey)
	if err != nil {
		return fmt.Errorf("failed to generate thumbprint for current key: %v", err)
	}

	if providedThumbprint != currentThumbprint {
		return errors.New("provided key does not match account's current key")
	}

	return nil
}

// validateJWK validates a JSON Web Key
func (h *HandlerGroup) validateJWK(jwk map[string]interface{}) error {
	// Check for required fields
	if _, ok := jwk["kty"]; !ok {
		return errors.New("missing kty field in JWK")
	}

	// Validate based on key type
	kty, ok := jwk["kty"].(string)
	if !ok {
		return errors.New("invalid kty field in JWK")
	}

	switch kty {
	case "RSA":
		if _, ok := jwk["n"]; !ok {
			return errors.New("missing n field in RSA JWK")
		}
		if _, ok := jwk["e"]; !ok {
			return errors.New("missing e field in RSA JWK")
		}
	case "EC":
		if _, ok := jwk["crv"]; !ok {
			return errors.New("missing crv field in EC JWK")
		}
		if _, ok := jwk["x"]; !ok {
			return errors.New("missing x field in EC JWK")
		}
		if _, ok := jwk["y"]; !ok {
			return errors.New("missing y field in EC JWK")
		}
	default:
		return fmt.Errorf("unsupported key type: %s", kty)
	}

	return nil
}

// validateKeysAreDifferent validates that two keys are different
func (h *HandlerGroup) validateKeysAreDifferent(oldKey, newKey map[string]interface{}) error {
	oldThumbprint, err := h.generateJWKThumbprint(oldKey)
	if err != nil {
		return fmt.Errorf("failed to generate thumbprint for old key: %v", err)
	}

	newThumbprint, err := h.generateJWKThumbprint(newKey)
	if err != nil {
		return fmt.Errorf("failed to generate thumbprint for new key: %v", err)
	}

	if oldThumbprint == newThumbprint {
		return errors.New("old and new keys are identical")
	}

	return nil
}

// generateJWKThumbprint generates a JWK thumbprint according to RFC 7638
func (h *HandlerGroup) generateJWKThumbprint(jwk map[string]interface{}) (string, error) {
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
		return "", errors.New("missing kty field in JWK")
	}

	// Sort keys and create canonical JSON
	keys := make([]string, 0, len(canonicalJWK))
	for k := range canonicalJWK {
		keys = append(keys, k)
	}
	// Simple sort
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}

	// Build canonical JSON with sorted keys
	jsonBytes, err := json.Marshal(canonicalJWK)
	if err != nil {
		return "", fmt.Errorf("failed to marshal canonical JWK: %v", err)
	}

	// Calculate SHA-256 thumbprint
	hash := sha256.Sum256(jsonBytes)

	// Return base64url-encoded thumbprint
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}
