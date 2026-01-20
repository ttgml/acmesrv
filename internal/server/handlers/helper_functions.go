package handlers

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"

	"acmesrv/internal/acme"
)

// ParseJWSRequest parses and validates a JWS request body
func (h *HandlerGroup) ParseJWSRequest(r *http.Request) (map[string]interface{}, error) {
	// Create a cache key based on request signature
	cacheKey := fmt.Sprintf("%s:%s:%s", r.Method, r.URL.Path, r.RemoteAddr)

	// Check cache first
	h.cacheMu.RLock()
	if cachedJWS, ok := h.jwsCache[cacheKey]; ok {
		h.cacheMu.RUnlock()
		return cachedJWS, nil
	}
	h.cacheMu.RUnlock()

	// Read the body
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("Failed to read request body: %v", err)
	}

	// Restore body for potential future reads
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	// Parse the JSON body
	var jws map[string]interface{}
	if err := json.Unmarshal(bodyBytes, &jws); err != nil {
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

	// Decode signature
	signature, err := base64.RawURLEncoding.DecodeString(signatureStr)
	if err != nil {
		return nil, fmt.Errorf("Invalid signature encoding: %v", err)
	}

	// Get protected header
	protectedVal, ok := jws["protected"]
	if !ok || protectedVal == nil {
		return nil, fmt.Errorf("Missing protected header")
	}
	protectedStr, ok := protectedVal.(string)
	if !ok {
		return nil, fmt.Errorf("Invalid protected header format")
	}

	// Decode protected header
	protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr)
	if err != nil {
		return nil, fmt.Errorf("Invalid protected header encoding: %v", err)
	}

	// Parse protected header JSON
	var protectedJSON map[string]interface{}
	if err := json.Unmarshal(protectedData, &protectedJSON); err != nil {
		return nil, fmt.Errorf("Invalid protected header JSON: %v", err)
	}

	// Validate nonce
	if nonce, ok := protectedJSON["nonce"].(string); ok {
		if !h.Service.ValidateNonce(nonce) {
			return nil, fmt.Errorf("Invalid or expired nonce")
		}
	} else {
		return nil, fmt.Errorf("Missing nonce in protected header")
	}

	// Validate URL integrity (RFC 8555 Section 6.4.1)
	if urlVal, ok := protectedJSON["url"].(string); ok {
		// Always construct full URL for comparison
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		// Use X-Forwarded-Host if available (for reverse proxy scenarios)
		host := r.Host
		if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
			host = forwardedHost
		}
		expectedURL := fmt.Sprintf("%s://%s%s", scheme, host, r.URL.RequestURI())

		if urlVal != expectedURL {
			return nil, fmt.Errorf("URL mismatch in JWS header: expected %s, got %s", expectedURL, urlVal)
		}
	} else {
		return nil, fmt.Errorf("Missing url in protected header")
	}

	// Get payload
	payloadVal, ok := jws["payload"]
	if !ok || payloadVal == nil {
		return nil, fmt.Errorf("Missing payload")
	}
	payloadStr, ok := payloadVal.(string)
	if !ok {
		return nil, fmt.Errorf("Invalid payload format")
	}

	if h.Debug && payloadStr != "" {
		log.Printf("[DEBUG] Raw payload string: %s", payloadStr)
	}

	// Handle empty payload (for GET-as-POST requests)
	if payloadStr == "" {
		// For empty payload, create an empty JSON object
		payloadJSON := make(map[string]interface{})

		// Return validated JWS with empty payload
		validatedJWS := map[string]interface{}{
			"protected": protectedJSON,
			"payload":   payloadJSON,
			"signature": signature,
		}

		// Cache the result
		cacheKey = fmt.Sprintf("%s:%s:%s", r.Method, r.URL.Path, r.RemoteAddr)
		h.cacheMu.Lock()
		h.jwsCache[cacheKey] = validatedJWS
		h.cacheMu.Unlock()

		return validatedJWS, nil
	}

	// Decode payload
	payloadData, err := base64.RawURLEncoding.DecodeString(payloadStr)
	if err != nil {
		return nil, fmt.Errorf("Invalid payload encoding: %v", err)
	}

	if h.Debug && len(payloadData) > 0 {
		log.Printf("[DEBUG] Decoded payload data: %s", string(payloadData))
	}

	// Parse payload JSON
	var payloadJSON map[string]interface{}
	if err := json.Unmarshal(payloadData, &payloadJSON); err != nil {
		return nil, fmt.Errorf("Invalid payload JSON: %v", err)
	}

	// Verify signature
	if err := h.verifyJWSSignature(protectedData, payloadData, signature, protectedJSON); err != nil {
		return nil, fmt.Errorf("Signature verification failed: %v", err)
	}

	// Return validated JWS with decoded data
	validatedJWS := map[string]interface{}{
		"protected": protectedJSON,
		"payload":   payloadJSON,
		"signature": signature,
	}

	// Cache the result
	cacheKey = fmt.Sprintf("%s:%s:%s", r.Method, r.URL.Path, r.RemoteAddr)
	h.cacheMu.Lock()
	h.jwsCache[cacheKey] = validatedJWS
	h.cacheMu.Unlock()

	return validatedJWS, nil
}

// SetCommonHeaders sets common ACME response headers including Link to directory
func (h *HandlerGroup) SetCommonHeaders(w http.ResponseWriter, r *http.Request) {
	// Set Link header pointing to directory (index relation)
	// This mimics Let's Encrypt's behavior: Link: <https://acme-v02.api.letsencrypt.org/directory>;rel="index"
	baseURL := h.GetBaseURL(r)
	directoryURL := fmt.Sprintf("%s/directory", baseURL)
	w.Header().Set("Link", fmt.Sprintf("<%s>;rel=\"index\"", directoryURL))
}

// RespondWithJSON sends a JSON response with the specified status code
func (h *HandlerGroup) RespondWithJSON(w http.ResponseWriter, r *http.Request, statusCode int, data interface{}) {
	// Set Link header pointing to directory (index relation)
	h.SetCommonHeaders(w, r)

	// Set Replay-Nonce header for all successful responses (RFC 8555 Section 6.5.1)
	// Only set for 2xx status codes
	if statusCode >= 200 && statusCode < 300 {
		nonce := h.Service.NewNonce()
		w.Header().Set("Replay-Nonce", nonce)
	}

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
func (h *HandlerGroup) HandleError(w http.ResponseWriter, r *http.Request, statusCode int, message string) {
	// Set common ACME headers including Link to directory
	h.SetCommonHeaders(w, r)

	// Always log errors for debugging
	log.Printf("[ERROR] %d: %s", statusCode, message)

	// Set Content-Type header
	w.Header().Set("Content-Type", "application/problem+json")
	// Set status code
	w.WriteHeader(statusCode)

	// Create error response
	errorResponse := map[string]interface{}{
		"detail":   message,
		"instance": r.URL.String(),
	}

	// Adjust error type based on status code and message
	switch statusCode {
	case http.StatusNotFound:
		// Check if this is an account not found error
		if strings.Contains(message, "account") || strings.Contains(message, "Account") {
			errorResponse["type"] = "urn:ietf:params:acme:error:accountDoesNotExist"
		} else {
			errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
		}
	case http.StatusUnauthorized:
		errorResponse["type"] = "urn:ietf:params:acme:error:unauthorized"
	case http.StatusConflict:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	case http.StatusBadRequest:
		// Special case for certificate already revoked
		if strings.Contains(strings.ToLower(message), "already revoked") {
			errorResponse["type"] = "urn:ietf:params:acme:error:alreadyRevoked"
			// Special case for invalid CSR
		} else if strings.Contains(strings.ToLower(message), "csr") {
			errorResponse["type"] = "urn:ietf:params:acme:error:badCSR"
			// Special case for invalid nonce
		} else if strings.Contains(strings.ToLower(message), "nonce") {
			errorResponse["type"] = "urn:ietf:params:acme:error:badNonce"
			// Special case for invalid contact
		} else if strings.Contains(strings.ToLower(message), "contact") {
			errorResponse["type"] = "urn:ietf:params:acme:error:invalidContact"
			// Special case for order not ready
		} else if strings.Contains(strings.ToLower(message), "order is not ready") {
			errorResponse["type"] = "urn:ietf:params:acme:error:orderNotReady"
			// Special case for rate limited
		} else if strings.Contains(strings.ToLower(message), "rate") {
			errorResponse["type"] = "urn:ietf:params:acme:error:rateLimited"
			// Special case for rejected identifier
		} else if strings.Contains(strings.ToLower(message), "identifier") {
			errorResponse["type"] = "urn:ietf:params:acme:error:rejectedIdentifier"
			// Special case for external account required
		} else if strings.Contains(strings.ToLower(message), "external account") {
			errorResponse["type"] = "urn:ietf:params:acme:error:externalAccountRequired"
			// Special case for user action required
		} else if strings.Contains(strings.ToLower(message), "user action") {
			errorResponse["type"] = "urn:ietf:params:acme:error:userActionRequired"
		} else {
			errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
		}
	case http.StatusInternalServerError:
		errorResponse["type"] = "urn:ietf:params:acme:error:serverInternal"
	case http.StatusMethodNotAllowed:
		errorResponse["type"] = "urn:ietf:params:acme:error:malformed"
	default:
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

// GetBaseURL constructs the base URL from the request
func (h *HandlerGroup) GetBaseURL(r *http.Request) string {
	// Get scheme (http or https)
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}

	// Get host - 优先使用X-Forwarded-Host
	host := r.Host
	if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
		host = forwardedHost
	}

	// Get port - 处理X-Forwarded-Port
	port := ""
	if forwardedPort := r.Header.Get("X-Forwarded-Port"); forwardedPort != "" {
		// 检查是否需要添加端口（非标准端口）
		if (scheme == "http" && forwardedPort != "80") || (scheme == "https" && forwardedPort != "443") {
			port = ":" + forwardedPort
		}
	}

	// 构建完整的主机地址
	fullHost := host + port

	// 从X-Forwarded-Prefix头获取路径前缀（nginx可以设置）
	if prefix := r.Header.Get("X-Forwarded-Prefix"); prefix != "" {
		return fmt.Sprintf("%s://%s%s", scheme, fullHost, prefix)
	}

	// 默认情况：没有前缀
	return fmt.Sprintf("%s://%s", scheme, fullHost)
}

// GetAccountIDFromJWS extracts the account ID from a JWS request
func (h *HandlerGroup) GetAccountIDFromJWS(jws map[string]interface{}) (string, error) {
	// Try to get protected header
	protectedVal, ok := jws["protected"]
	if !ok || protectedVal == nil {
		return "", fmt.Errorf("Missing protected header")
	}

	var protectedJSON map[string]interface{}

	// ParseJWSRequest already decoded the protected header, so it's a map[string]interface{}
	if protectedJSON, ok = protectedVal.(map[string]interface{}); ok {
		// Protected header is already parsed
	} else if protectedStr, ok := protectedVal.(string); ok {
		// Fallback: if for some reason it's still a string, decode it
		protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr)
		if err != nil {
			return "", fmt.Errorf("Invalid protected header encoding: %v", err)
		}
		if err := json.Unmarshal(protectedData, &protectedJSON); err != nil {
			return "", fmt.Errorf("Invalid protected header JSON: %v", err)
		}
	} else {
		return "", fmt.Errorf("Invalid protected header format")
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

// verifyJWSSignature verifies the JWS signature
func (h *HandlerGroup) verifyJWSSignature(protectedData, payloadData, signature []byte, protectedJSON map[string]interface{}) error {
	// Get the signing key from protected header
	var publicKey crypto.PublicKey

	// Try to get JWK from protected header
	if jwkVal, ok := protectedJSON["jwk"]; ok && jwkVal != nil {
		jwk, ok := jwkVal.(map[string]interface{})
		if !ok {
			return fmt.Errorf("invalid JWK format")
		}

		// Convert JWK to public key
		key, err := h.jwkToPublicKey(jwk)
		if err != nil {
			return fmt.Errorf("failed to convert JWK to public key: %v", err)
		}
		publicKey = key
	} else if kid, ok := protectedJSON["kid"].(string); ok {
		// Get account by kid and extract public key
		accountID, err := h.extractAccountIDFromKid(kid)
		if err != nil {
			return fmt.Errorf("failed to extract account ID from kid: %v", err)
		}

		account, err := h.Service.GetAccountByID(accountID)
		if err != nil {
			return fmt.Errorf("failed to get account: %v", err)
		}

		// Parse account key to get public key
		var accountJWK map[string]interface{}
		if err := json.Unmarshal(account.Key, &accountJWK); err != nil {
			return fmt.Errorf("failed to parse account JWK: %v", err)
		}

		key, err := h.jwkToPublicKey(accountJWK)
		if err != nil {
			return fmt.Errorf("failed to convert account JWK to public key: %v", err)
		}
		publicKey = key
	} else {
		return fmt.Errorf("missing JWK or kid in protected header")
	}

	// Create signing input: protected header + "." + payload
	signingInput := base64.RawURLEncoding.EncodeToString(protectedData) + "." +
		base64.RawURLEncoding.EncodeToString(payloadData)

	// Hash the signing input using SHA-256
	hash := sha256.Sum256([]byte(signingInput))

	// Verify signature based on key type
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], signature)
	case *ecdsa.PublicKey:
		// For ECDSA in JWS, signature format is R||S (P1363 format), not ASN.1 DER
		// Each component should be curve size in bytes
		curveSize := (key.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*curveSize {
			return fmt.Errorf("invalid ECDSA signature length: got %d, expected %d", len(signature), 2*curveSize)
		}

		// Split signature into R and S components
		r := new(big.Int).SetBytes(signature[:curveSize])
		s := new(big.Int).SetBytes(signature[curveSize:])

		// Verify signature using ECDSA
		if !ecdsa.Verify(key, hash[:], r, s) {
			return fmt.Errorf("ECDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported key type")
	}
}

// jwkToPublicKey converts JWK to public key
func (h *HandlerGroup) jwkToPublicKey(jwk map[string]interface{}) (crypto.PublicKey, error) {
	kty, ok := jwk["kty"].(string)
	if !ok {
		return nil, fmt.Errorf("missing kty field")
	}

	switch kty {
	case "RSA":
		// Extract RSA parameters
		eStr, ok := jwk["e"].(string)
		if !ok {
			return nil, fmt.Errorf("missing e field for RSA key")
		}
		nStr, ok := jwk["n"].(string)
		if !ok {
			return nil, fmt.Errorf("missing n field for RSA key")
		}

		// Decode base64url parameters
		eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
		if err != nil {
			return nil, fmt.Errorf("failed to decode e parameter: %v", err)
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
		if err != nil {
			return nil, fmt.Errorf("failed to decode n parameter: %v", err)
		}

		// Create RSA public key
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(new(big.Int).SetBytes(eBytes).Int64()),
		}, nil

	case "EC":
		// Extract EC parameters
		crv, ok := jwk["crv"].(string)
		if !ok {
			return nil, fmt.Errorf("missing crv field for EC key")
		}
		xStr, ok := jwk["x"].(string)
		if !ok {
			return nil, fmt.Errorf("missing x field for EC key")
		}
		yStr, ok := jwk["y"].(string)
		if !ok {
			return nil, fmt.Errorf("missing y field for EC key")
		}

		// Decode base64url parameters
		xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
		if err != nil {
			return nil, fmt.Errorf("failed to decode x parameter: %v", err)
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
		if err != nil {
			return nil, fmt.Errorf("failed to decode y parameter: %v", err)
		}

		// Determine curve based on crv parameter
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve: %s", crv)
		}

		// Create EC public key
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported key type: %s", kty)
	}
}

// extractAccountIDFromKid extracts account ID from kid URL
func (h *HandlerGroup) extractAccountIDFromKid(kid string) (string, error) {
	// Expected format: https://example.com/account/{accountID}
	parts := strings.Split(kid, "/account/")
	if len(parts) != 2 {
		return "", fmt.Errorf("invalid kid format")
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
	// Set common headers
	h.SetCommonHeaders(w, r)
	// Return 204 No Content with empty body
	w.WriteHeader(http.StatusNoContent)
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

// getClientIdentifier 获取客户端标识符用于速率限制
// 优先使用账户ID，如果没有则使用IP地址
func (h *HandlerGroup) getClientIdentifier(r *http.Request, jws map[string]interface{}) string {
	// 尝试从JWS中提取账户ID
	if jws != nil {
		accountID, err := h.GetAccountIDFromJWS(jws)
		if err == nil && accountID != "" {
			return "account:" + accountID
		}
	}

	// 使用IP地址作为标识符
	// 处理代理情况
	clientIP := r.RemoteAddr
	if forwardedFor := r.Header.Get("X-Forwarded-For"); forwardedFor != "" {
		// X-Forwarded-For 可能包含多个IP，取第一个
		parts := strings.Split(forwardedFor, ",")
		clientIP = strings.TrimSpace(parts[0])
	}

	// 移除端口号（如果存在）
	if idx := strings.LastIndex(clientIP, ":"); idx != -1 {
		// 检查是否是IPv6地址
		if strings.Contains(clientIP, "[") {
			// IPv6格式: [::1]:port
			endIdx := strings.LastIndex(clientIP, "]")
			if endIdx != -1 {
				clientIP = clientIP[1:endIdx] // 移除方括号
			}
		} else {
			// IPv4格式: 127.0.0.1:port
			clientIP = clientIP[:idx]
		}
	}

	return "ip:" + clientIP
}
