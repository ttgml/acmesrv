package handlers

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
)

// HandleRevokeCert handles the ACME certificate revocation endpoint
func (h *HandlerGroup) HandleRevokeCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.HandleError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Extract account ID from JWS
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, http.StatusUnauthorized, err.Error())
		return
	}

	// Get payload
	payload, ok := jws["payload"].(map[string]interface{})
	if !ok {
		h.HandleError(w, http.StatusBadRequest, "Invalid payload format")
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
			h.HandleError(w, http.StatusBadRequest, "Invalid certificate encoding: "+err.Error())
			return
		}
	} else {
		h.HandleError(w, http.StatusBadRequest, "Missing certificate field")
		return
	}

	// Get reason field (optional)
	if reasonField, ok := payload["reason"].(float64); ok {
		reason = int(reasonField)
		// Validate reason code
		if reason < 0 || reason > 10 {
			h.HandleError(w, http.StatusBadRequest, "Invalid revocation reason code")
			return
		}
	}

	// Revoke the certificate
	if err := h.Service.RevokeCertificate(accountID, certData, reason); err != nil {
		// Handle specific error cases
		switch err.Error() {
		case "certificate already revoked":
			h.HandleError(w, http.StatusBadRequest, "Certificate already revoked")
		case "certificate was not issued by this CA":
			h.HandleError(w, http.StatusBadRequest, "Certificate was not issued by this CA")
		case "account does not have authority to revoke this certificate":
			h.HandleError(w, http.StatusUnauthorized, "Account does not have authority to revoke this certificate")
		default:
			if h.Debug {
				log.Printf("[ERROR] Certificate revocation failed: %v", err)
			}
			h.HandleError(w, http.StatusInternalServerError, "Certificate revocation failed")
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

// Revocation reason codes according to RFC 5280
const (
	RevocationReasonUnspecified          = 0
	RevocationReasonKeyCompromise        = 1
	RevocationReasonCACompromise         = 2
	RevocationReasonAffiliationChanged    = 3
	RevocationReasonSuperseded           = 4
	RevocationReasonCessationOfOperation = 5
	RevocationReasonCertificateHold      = 6
	RevocationReasonRemoveFromCRL        = 8
	RevocationReasonPrivilegeWithdrawn   = 9
	RevocationReasonAACompromise        = 10
)