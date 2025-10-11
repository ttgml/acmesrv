package handlers

import (
	"log"
	"net/http"
	"strings"
)

// HandleCertificate handles the ACME certificate download endpoint
func (h *HandlerGroup) HandleCertificate(w http.ResponseWriter, r *http.Request) {
	// ACME客户端使用POST-as-GET方法获取证书
	if r.Method != "GET" && r.Method != "POST" {
		h.HandleError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract certificate ID from URL
	certificateID := strings.TrimPrefix(r.URL.Path, "/cert/")
	if certificateID == "" || strings.Contains(certificateID, "/") {
		h.HandleError(w, http.StatusBadRequest, "Invalid certificate ID")
		return
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] Certificate download request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Certificate ID: %s", certificateID)
	}

	// Get certificate from database
	certificate, err := h.Service.GetCertificateByID(certificateID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			h.HandleError(w, http.StatusNotFound, "Certificate not found")
		} else {
			h.HandleError(w, http.StatusInternalServerError, "Failed to retrieve certificate")
		}
		return
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)
	
	// Set Content-Type header
	w.Header().Set("Content-Type", "application/pkix-cert")
	
	// Return certificate data
	w.Write(certificate.CertificatePEM)
}
