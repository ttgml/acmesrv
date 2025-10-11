package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"acmesrv/internal/acme"
)

// ParseJWSRequest parses a JWS request body
func (h *HandlerGroup) ParseJWSRequest(r *http.Request) (map[string]interface{}, error) {
	// Parse the JSON body
	var jws map[string]interface{}
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&jws); err != nil {
		return nil, fmt.Errorf("Invalid JWS format: %v", err)
	}

	// Validate JWS structure
	signatureVal, ok := jws["signature"]
	if !ok || signatureVal == nil {
		return nil, fmt.Errorf("Missing signature")
	}
	signatureStr, ok := signatureVal.(string)
	if !ok {
		return nil, fmt.Errorf("Invalid signature format")
	}

	// Try to decode signature to verify it's valid base64 URL encoded
	_, err := base64.RawURLEncoding.DecodeString(signatureStr)
	if err != nil {
		return nil, fmt.Errorf("Invalid signature encoding: %v", err)
	}

	// protected header is optional according to the protocol
	protectedVal, ok := jws["protected"]
	if ok && protectedVal != nil {
		protectedStr, ok := protectedVal.(string)
		if !ok {
			return nil, fmt.Errorf("Invalid protected header format")
		}

		// Try to decode protected header to verify it's valid base64 URL encoded
		_, err := base64.RawURLEncoding.DecodeString(protectedStr)
		if err != nil {
			return nil, fmt.Errorf("Invalid protected header encoding: %v", err)
		}
	}

	return jws, nil
}

// RespondWithJSON sends a JSON response with the specified status code
func (h *HandlerGroup) RespondWithJSON(w http.ResponseWriter, statusCode int, data interface{}) {
	// Set Content-Type header
	w.Header().Set("Content-Type", "application/json")
	// Set status code
	w.WriteHeader(statusCode)

	// Encode data to JSON
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ") // Pretty print for debugging
	if err := encoder.Encode(data); err != nil {
		// If encoding fails, send a plain text error message
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(fmt.Sprintf("Error encoding response: %v", err)))
	}
}

// HandleError sends an error response with the specified status code
func (h *HandlerGroup) HandleError(w http.ResponseWriter, statusCode int, message string) {
	// Debug logging for errors
	if h.Debug {
		log.Printf("[ERROR] %d: %s", statusCode, message)
	}

	// Set Content-Type header
	w.Header().Set("Content-Type", "application/problem+json")
	// Set status code
	w.WriteHeader(statusCode)

	// Create error response
	errorResponse := map[string]interface{}{
		"type":   "urn:ietf:params:acme:error:badRequest",
		"detail": message,
	}

	// Adjust error type based on status code
	switch statusCode {
	case http.StatusNotFound:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	case http.StatusUnauthorized:
		errorResponse["type"] = "urn:ietf:params:acme:error:unauthorized"
	case http.StatusConflict:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	}

	// Encode error response to JSON
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ") // Pretty print for debugging
	if err := encoder.Encode(errorResponse); err != nil {
		// If encoding fails, send a plain text error message
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(fmt.Sprintf("Error encoding error response: %v", err)))
	}
}

// handleError is a standalone function for error handling
func handleError(w http.ResponseWriter, statusCode int, message string) {
	// Set Content-Type header
	w.Header().Set("Content-Type", "application/problem+json")
	// Set status code
	w.WriteHeader(statusCode)

	// Create error response
	errorResponse := map[string]interface{}{
		"type":   "urn:ietf:params:acme:error:badRequest",
		"detail": message,
	}

	// Adjust error type based on status code
	switch statusCode {
	case http.StatusNotFound:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	case http.StatusUnauthorized:
		errorResponse["type"] = "urn:ietf:params:acme:error:unauthorized"
	case http.StatusConflict:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	}

	// Encode error response to JSON
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(errorResponse); err != nil {
		// If encoding fails, send a plain text error message
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(fmt.Sprintf("Error encoding error response: %v", err)))
	}
}

// GetBaseURL constructs the base URL from the request
func (h *HandlerGroup) GetBaseURL(r *http.Request) string {
	// Get scheme (http or https)
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}

	// Get host
	host := r.Host

	// Return base URL
	return fmt.Sprintf("%s://%s", scheme, host)
}

// GetAccountIDFromJWS extracts the account ID from a JWS request
func (h *HandlerGroup) GetAccountIDFromJWS(jws map[string]interface{}) (string, error) {
	// Try to get protected header
	protectedVal, ok := jws["protected"]
	if !ok || protectedVal == nil {
		return "", fmt.Errorf("Missing protected header")
	}
	protectedStr, ok := protectedVal.(string)
	if !ok {
		return "", fmt.Errorf("Invalid protected header format")
	}

	// Decode protected header (base64 URL encoded)
	protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr)
	if err != nil {
		return "", fmt.Errorf("Invalid protected header encoding: %v", err)
	}

	// Parse protected header JSON
	var protectedJSON map[string]interface{}
	if err := json.Unmarshal(protectedData, &protectedJSON); err != nil {
		return "", fmt.Errorf("Invalid protected header JSON: %v", err)
	}

	// Extract kid (key ID) which contains the account URL
	kid, ok := protectedJSON["kid"].(string)
	if !ok {
		// Fallback to extracting account ID from JWK
		jwk, ok := protectedJSON["jwk"].(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("Missing kid or jwk in protected header")
		}

		// Find account by JWK
		account, exists := h.Service.GetAccountByJWK(jwk)
		if !exists {
			return "", fmt.Errorf("Account not found")
		}

		return account.ID, nil
	}

	// Extract account ID from kid URL
	parts := strings.Split(kid, "/account/")
	if len(parts) != 2 {
		return "", fmt.Errorf("Invalid kid format")
	}

	return parts[1], nil
}

// HandleNewNonce handles the ACME new nonce endpoint
func (h *HandlerGroup) HandleNewNonce(w http.ResponseWriter, r *http.Request) {
	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)
	// Set Content-Type header
	w.Header().Set("Content-Type", "application/octet-stream")
	// Return 200 OK with empty body
	w.WriteHeader(http.StatusOK)
}

// GetOrderByID 获取指定ID的订单
func (h *HandlerGroup) GetOrderByID(orderID string) (*acme.Order, error) {
	// 使用 Service 的 GetOrderByID 方法从数据库获取订单
	order, err := h.Service.GetOrderByID(orderID)
	if err != nil {
		if h.Debug {
			log.Printf("DEBUG: Failed to get order %s: %v", orderID, err)
		}
		return nil, err
	}
	return order, nil
}
