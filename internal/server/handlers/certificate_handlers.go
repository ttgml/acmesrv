package handlers

import (
	"crypto/x509"
	"encoding/pem"
	"log"
	"net/http"
	"strings"

	"acmesrv/internal/acme"
)

// HandleCertificate handles the ACME certificate download endpoint
func (h *HandlerGroup) HandleCertificate(w http.ResponseWriter, r *http.Request) {
	// ACME客户端使用POST-as-GET方法获取证书
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract certificate ID from URL
	certificateID := strings.TrimPrefix(r.URL.Path, "/cert/")
	if certificateID == "" || strings.Contains(certificateID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid certificate ID")
		return
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] Certificate download request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Certificate ID: %s", certificateID)
	}

	// Authenticate the request (POST-as-GET, RFC 8555 Section 7.4.2).
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Get certificate from database
	certificate, err := h.Service.GetCertificateByID(certificateID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			h.HandleError(w, r, http.StatusNotFound, "Certificate not found")
		} else {
			h.HandleError(w, r, http.StatusInternalServerError, "Failed to retrieve certificate")
		}
		return
	}

	// Verify that the authenticated account owns the order that produced this certificate.
	order, err := h.Service.GetOrderByID(certificate.OrderID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}
	if order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Check if certificate has been revoked
	if acmeService, ok := h.Service.(*acme.Service); ok {
		// Parse certificate to get serial number
		block, _ := pem.Decode(certificate.CertificatePEM)
		if block != nil && block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				serialNumber := cert.SerialNumber.String()
				if acmeService.IsCertificateRevoked(serialNumber) {
					h.HandleError(w, r, http.StatusBadRequest, "Certificate has been revoked")
					return
				}
			}
		}
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)

	// Set Content-Type header for PEM certificate chain (ACME standard)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")

	// Return certificate data
	w.Write(certificate.CertificatePEM)
}
