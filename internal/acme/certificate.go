package acme

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

// validateCSRAgainstOrder validates that the CSR contains only domains from the order
func (s *Service) validateCSRAgainstOrder(csr *x509.CertificateRequest, order *Order) error {
	// Get the list of domains from the order identifiers
	orderDomains := make(map[string]bool)
	for _, identifier := range order.Identifiers {
		if identifier.Type == "dns" {
			domain := identifier.Value
			// Handle wildcard domains
			if strings.HasPrefix(domain, "*.") {
				// For wildcard domains, we need to check both the wildcard and the base domain
				baseDomain := domain[2:] // Remove "*."
				orderDomains[domain] = true
				orderDomains[baseDomain] = true
			} else {
				orderDomains[domain] = true
			}
		}
	}

	// Get domains from CSR
	csrDomains := make(map[string]bool)

	// Add the common name
	if csr.Subject.CommonName != "" {
		csrDomains[csr.Subject.CommonName] = true
	}

	// Add SANs (Subject Alternative Names)
	for _, ext := range csr.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 17}) { // OID for SubjectAltName
			var sanExtension struct {
				DNSNames []string `asn1:"optional,tag:2"`
			}
			_, err := asn1.Unmarshal(ext.Value, &sanExtension)
			if err == nil {
				for _, dnsName := range sanExtension.DNSNames {
					csrDomains[dnsName] = true
				}
			}
		}
	}

	// Check that all CSR domains are in the order
	for domain := range csrDomains {
		if !orderDomains[domain] {
			return fmt.Errorf("domain '%s' in CSR is not in the order identifiers", domain)
		}
	}

	// Check that at least one domain from the order is in the CSR
	hasMatchingDomain := false
	for domain := range orderDomains {
		if csrDomains[domain] {
			hasMatchingDomain = true
			break
		}
	}

	if !hasMatchingDomain {
		return fmt.Errorf("CSR must contain at least one domain from the order identifiers")
	}

	return nil
}

// GetCertificateByID returns a certificate by its ID
func (s *Service) GetCertificateByID(id string) (*Certificate, error) {
	// Get certificate from database
	cert, err := s.db.GetCertificateByID(id)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %v", err)
	}
	if cert == nil {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}

// GetCertificateBySerialNumber returns a certificate by its serial number
func (s *Service) GetCertificateBySerialNumber(serialNumber string) (*Certificate, error) {
	// Get certificate from database by serial number
	cert, err := s.db.GetCertificateBySerialNumber(serialNumber)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate by serial number: %v", err)
	}
	if cert == nil {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}
