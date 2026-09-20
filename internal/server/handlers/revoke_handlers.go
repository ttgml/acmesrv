package handlers

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"strings"
)

// HandleRevokeCert handles the ACME certificate revocation endpoint
func (h *HandlerGroup) HandleRevokeCert(w http.ResponseWriter, r *http.Request) {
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

	// Rate limiting check - use account ID or IP as identifier
	clientIdentifier := h.getClientIdentifier(r, jws)
	allowed, retryAfter := h.Service.CheckRateLimitWithRetry(clientIdentifier)
	if !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
		h.HandleError(w, r, http.StatusTooManyRequests, fmt.Sprintf("Rate limit exceeded. Please retry after %d seconds", retryAfter))
		return
	}

	// Extract account ID from JWS (try account key first)
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		// If account key lookup fails, this might be a certificate key revocation
		// We'll handle this case below by checking if the signing key matches the certificate
		if h.Debug {
			log.Printf("[DEBUG] Account key lookup failed: %v", err)
			log.Printf("[DEBUG] This might be a certificate key revocation request")
		}
	} else {
		if h.Debug {
			log.Printf("[DEBUG] Account key lookup succeeded: %s", accountID)
		}
	}

	// Get payload
	payload, ok := jws["payload"].(map[string]interface{})
	if !ok {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid payload format")
		return
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] Certificate revocation request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Account ID: %s", accountID)
		payloadJSON, _ := json.MarshalIndent(payload, "", "  ")
		log.Printf("[DEBUG] JWS payload: %s", string(payloadJSON))
	}

	// Extract certificate data from payload
	var certData []byte
	var reason int = 0 // Default reason: unspecified

	// Get certificate field (can be either "certificate" or "certificate" in base64url encoding)
	if certField, ok := payload["certificate"].(string); ok && certField != "" {
		certData, err = base64.RawURLEncoding.DecodeString(certField)
		if err != nil {
			h.HandleError(w, r, http.StatusBadRequest, "Invalid certificate encoding: "+err.Error())
			return
		}
	} else {
		h.HandleError(w, r, http.StatusBadRequest, "Missing certificate field")
		return
	}

	// Get reason field (optional)
	if reasonField, ok := payload["reason"].(float64); ok {
		reason = int(reasonField)
		// Validate reason code
		if reason < 0 || reason > 10 {
			h.HandleError(w, r, http.StatusBadRequest, "Invalid revocation reason code")
			return
		}
	}

	// Determine the revocation method and validate authorization
	var revocationAccountID string

	if accountID != "" {
		// Account key revocation - use the account ID directly
		revocationAccountID = accountID
		if h.Debug {
			log.Printf("[DEBUG] Using account key revocation for account: %s", accountID)
		}
	} else {
		// Certificate key revocation - need to validate that the signing key matches the certificate
		if h.Debug {
			log.Printf("[DEBUG] Attempting certificate key revocation")
		}

		// Parse the certificate to get the public key
		cert, err := x509.ParseCertificate(certData)
		if err != nil {
			h.HandleError(w, r, http.StatusBadRequest, "Invalid certificate data: "+err.Error())
			return
		}

		// Get the signing key from the JWS
		protectedVal, ok := jws["protected"]
		if !ok {
			h.HandleError(w, r, http.StatusBadRequest, "Missing protected header")
			return
		}

		protectedJSON, ok := protectedVal.(map[string]interface{})
		if !ok {
			h.HandleError(w, r, http.StatusBadRequest, "Invalid protected header format")
			return
		}

		// Get JWK from protected header
		jwkVal, ok := protectedJSON["jwk"]
		if !ok {
			h.HandleError(w, r, http.StatusBadRequest, "Certificate key revocation requires JWK in protected header")
			return
		}

		jwk, ok := jwkVal.(map[string]interface{})
		if !ok {
			h.HandleError(w, r, http.StatusBadRequest, "Invalid JWK format")
			return
		}

		// Convert JWK to public key
		signingKey, err := h.jwkToPublicKey(jwk)
		if err != nil {
			h.HandleError(w, r, http.StatusBadRequest, "Failed to convert JWK to public key: "+err.Error())
			return
		}

		// Compare the signing key with the certificate's public key
		if !h.publicKeysEqual(signingKey, cert.PublicKey) {
			h.HandleError(w, r, http.StatusUnauthorized, "Signing key does not match certificate key")
			return
		}

		// For certificate key revocation, we need to find the account that issued this certificate
		// We do this by looking up the certificate in our database to find the order and account
		if h.Debug {
			log.Printf("[DEBUG] Looking up certificate in database to find issuing account")
		}

		// Use the already parsed certificate to get serial number

		serialNumber := cert.SerialNumber.String()

		// Get certificate from database by serial number
		dbCert, err := h.Service.GetCertificateBySerialNumber(serialNumber)
		if err != nil {
			if h.Debug {
				log.Printf("[DEBUG] Certificate not found in database: %v", err)
			}
			h.HandleError(w, r, http.StatusBadRequest, "Certificate was not issued by this CA")
			return
		}

		// Get the order associated with this certificate
		order, err := h.Service.GetOrderByID(dbCert.OrderID)
		if err != nil {
			if h.Debug {
				log.Printf("[DEBUG] Order not found for certificate: %v", err)
			}
			h.HandleError(w, r, http.StatusInternalServerError, "Failed to find order for certificate")
			return
		}

		// Use the account ID from the order
		revocationAccountID = order.AccountID
		if h.Debug {
			log.Printf("[DEBUG] Certificate key revocation validated successfully, issuing account: %s", revocationAccountID)
		}
	}

	// Revoke the certificate
	if h.Debug {
		log.Printf("[DEBUG] About to call RevokeCertificate with accountID: %s", revocationAccountID)
	}
	if err := h.Service.RevokeCertificate(revocationAccountID, certData, reason); err != nil {
		// Handle specific error cases. Errors may be wrapped, so match substrings.
		if h.Debug {
			log.Printf("[DEBUG] RevokeCertificate failed with error: %v", err)
		}
		msg := err.Error()
		switch {
		case strings.Contains(msg, "already revoked"):
			// According to RFC 8555, if the certificate is already revoked, we should return 200 OK
			// This is because the client requested revocation and the certificate is indeed revoked
			if h.Debug {
				log.Printf("[DEBUG] Certificate is already revoked, returning 200 OK per RFC 8555")
			}
			// Generate new nonce and return success
			nonce := h.Service.NewNonce()
			w.Header().Set("Replay-Nonce", nonce)
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("{}"))
			return
		case strings.Contains(msg, "was not issued by this CA"):
			h.HandleError(w, r, http.StatusBadRequest, "Certificate was not issued by this CA")
			return
		case strings.Contains(msg, "authority to revoke"):
			h.HandleError(w, r, http.StatusUnauthorized, "Account does not have authority to revoke this certificate")
			return
		default:
			if h.Debug {
				log.Printf("[ERROR] Certificate revocation failed: %v", err)
			}
			h.HandleError(w, r, http.StatusInternalServerError, "Certificate revocation failed")
			return
		}
	}

	if h.Debug {
		log.Printf("[DEBUG] RevokeCertificate succeeded")
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	w.Header().Set("Replay-Nonce", nonce)

	if h.Debug {
		log.Printf("[DEBUG] Certificate revocation successful, returning 200 OK")
	}

	// Return success response (200 OK)
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

// publicKeysEqual compares two public keys for equality
func (h *HandlerGroup) publicKeysEqual(key1, key2 interface{}) bool {
	// Use reflect.DeepEqual for comprehensive comparison
	// This works for both RSA and ECDSA public keys
	return reflect.DeepEqual(key1, key2)
}

// Revocation reason codes according to RFC 5280
const (
	RevocationReasonUnspecified          = 0
	RevocationReasonKeyCompromise        = 1
	RevocationReasonCACompromise         = 2
	RevocationReasonAffiliationChanged   = 3
	RevocationReasonSuperseded           = 4
	RevocationReasonCessationOfOperation = 5
	RevocationReasonCertificateHold      = 6
	RevocationReasonRemoveFromCRL        = 8
	RevocationReasonPrivilegeWithdrawn   = 9
	RevocationReasonAACompromise         = 10
)
