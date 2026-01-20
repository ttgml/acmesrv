package handlers

import (
	"log"
	"net/http"
)

// HandleCRL handles the CRL distribution point endpoint
func (h *HandlerGroup) HandleCRL(w http.ResponseWriter, r *http.Request) {
	// Only support GET method
	if r.Method != "GET" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Check if CRL is configured
	if !h.Service.IsCRLConfigured() {
		h.HandleError(w, r, http.StatusNotFound, "CRL distribution point not configured")
		return
	}

	// Get CRL data
	crlData, err := h.Service.GetCRL()
	if err != nil {
		log.Printf("[ERROR] Failed to get CRL: %v", err)
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to retrieve CRL")
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Content-Disposition", "attachment; filename=\"acme.crl\"")
	w.Header().Set("Cache-Control", "public, max-age=3600") // Cache for 1 hour

	// Set common ACME headers
	h.SetCommonHeaders(w, r)

	// Write CRL data
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(crlData); err != nil {
		log.Printf("[ERROR] Failed to write CRL response: %v", err)
	}
}
