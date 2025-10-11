package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strings"
)

// HandleCertificate handles the ACME certificate download endpoint
func (h *HandlerGroup) HandleCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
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

	// Since GetCertificateByID is not in Service interface, we'll return a mock certificate
	// In a real implementation, this would query the database
	if certificateID != "" {
		// Generate new nonce
		nonce := h.Service.NewNonce()
		// Set Replay-Nonce header
		w.Header().Set("Replay-Nonce", nonce)
		
		// Set Content-Type header
		w.Header().Set("Content-Type", "application/pkix-cert")
		// Return mock certificate data
		w.Write([]byte(fmt.Sprintf("Mock certificate data for %s", certificateID)))
		return
	}

	// If certificate ID is empty or not found, return 404
	h.HandleError(w, http.StatusNotFound, "Certificate not found")
}
