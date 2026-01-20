package acme

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
)

// RevokeCertificate revokes a certificate based on the provided certificate data or serial number
func (s *Service) RevokeCertificate(accountID string, certData []byte, reason int) error {
	// Parse the certificate
	cert, err := s.parseCertificate(certData)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %v", err)
	}

	// Get serial number as string
	serialNumber := cert.SerialNumber.String()
	log.Printf("[DEBUG] RevokeCertificate: Attempting to revoke certificate %s for account %s", serialNumber, accountID)

	// Check if certificate is already revoked by checking database
	if s.IsCertificateRevoked(serialNumber) {
		log.Printf("[DEBUG] RevokeCertificate: Certificate %s is already revoked", serialNumber)
		return errors.New("certificate already revoked")
	}

	log.Printf("[DEBUG] RevokeCertificate: Certificate %s is not revoked, proceeding with revocation", serialNumber)

	// Verify that the account has authority to revoke this certificate
	if err := s.verifyRevocationAuthority(accountID, cert); err != nil {
		return fmt.Errorf("unauthorized revocation request: %v", err)
	}

	// Revoke certificate in database
	if err := s.db.RevokeCertificate(serialNumber, reason); err != nil {
		return fmt.Errorf("failed to revoke certificate in database: %v", err)
	}

	// Invalidate CRL cache if CRL is configured
	if s.IsCRLConfigured() {
		s.InvalidateCRLCache()
		log.Printf("[DEBUG] CRL cache invalidated after revocation")
	}

	// Log the revocation
	log.Printf("Certificate revoked: Serial=%s, Reason=%d, Account=%s", serialNumber, reason, accountID)

	return nil
}

// parseCertificate parses certificate data in PEM or DER format
func (s *Service) parseCertificate(certData []byte) (*x509.Certificate, error) {
	// Try PEM format first
	block, _ := pem.Decode(certData)
	if block != nil {
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
		return nil, errors.New("invalid PEM block type for certificate")
	}

	// Try DER format
	cert, err := x509.ParseCertificate(certData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate in DER format: %v", err)
	}

	return cert, nil
}

// verifyRevocationAuthority verifies that the account has authority to revoke the certificate
func (s *Service) verifyRevocationAuthority(accountID string, cert *x509.Certificate) error {
	// Check if the certificate was issued by our CA
	if cert.Issuer.CommonName != s.ca.Certificate.Subject.CommonName {
		return errors.New("certificate was not issued by this CA")
	}

	// Special case: certificate key revocation
	// If the accountID is "certificate-key-revocation", it means the request is using the certificate key
	// In this case, we allow revocation because possessing the private key proves control
	if accountID == "certificate-key-revocation" {
		return nil
	}

	// Find the order associated with this certificate
	// We need to search by certificate serial number or other identifying information
	// For now, we'll check if the account has any orders for the domains in the certificate

	// Get all orders for this account
	orders, err := s.db.GetOrdersByAccountID(accountID)
	if err != nil {
		return fmt.Errorf("failed to get orders for account: %v", err)
	}

	// Check if any of the account's orders match the certificate domains
	certDomains := append(cert.DNSNames, cert.Subject.CommonName)
	for _, order := range orders {
		for _, identifier := range order.Identifiers {
			for _, domain := range certDomains {
				if identifier.Value == domain {
					// Found a matching domain in an order for this account
					return nil
				}
			}
		}
	}

	return errors.New("account does not have authority to revoke this certificate")
}

// IsCertificateRevoked checks if a certificate has been revoked
func (s *Service) IsCertificateRevoked(serialNumber string) bool {
	// Check database for revocation status
	cert, err := s.db.GetCertificateBySerialNumber(serialNumber)
	if err != nil {
		log.Printf("[DEBUG] IsCertificateRevoked: Certificate not found for serial %s: %v", serialNumber, err)
		return false // Certificate not found
	}

	log.Printf("[DEBUG] IsCertificateRevoked: Certificate %s status = %s", serialNumber, cert.Status)
	return cert.Status == "revoked"
}
