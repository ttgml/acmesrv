package handlers

import (
	"fmt"
	"log"
	"net/http"
	"os"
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

	// Since GetCertificateByID is not in Service interface, we'll return a mock certificate
	// In a real implementation, this would query the database
	if certificateID != "" {
		// Generate new nonce
		nonce := h.Service.NewNonce()
		// Set Replay-Nonce header
		w.Header().Set("Replay-Nonce", nonce)
		
		// Set Content-Type header
		w.Header().Set("Content-Type", "application/pkix-cert")
		
		// 读取实际的证书文件
		certPath := fmt.Sprintf("%s/%s.crt", h.Service.GetCertDir(), certificateID)
		certData, err := os.ReadFile(certPath)
		if err != nil {
			h.HandleError(w, http.StatusInternalServerError, "Failed to read certificate file")
			return
		}
		
		// Return certificate data
		w.Write(certData)
		return
	}

	// If certificate ID is empty or not found, return 404
	h.HandleError(w, http.StatusNotFound, "Certificate not found")
}
