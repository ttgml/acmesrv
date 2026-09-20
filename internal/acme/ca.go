package acme

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// CA represents a certificate authority
type CA struct {
	Certificate *x509.Certificate
	PrivateKey  interface{}
	CRLURL      string // CRL distribution point URL
}

// NewCA creates a new certificate authority from the given certificate and private key files
func NewCA(certPath, keyPath string) (*CA, error) {
	// Read CA certificate
	caCertData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, errors.New("failed to read CA certificate: " + err.Error())
	}

	// Parse CA certificate
	caCertBlock, _ := pem.Decode(caCertData)
	if caCertBlock == nil {
		return nil, errors.New("failed to parse CA certificate")
	}

	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, errors.New("failed to parse CA certificate: " + err.Error())
	}

	// Read CA private key
	caKeyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, errors.New("failed to read CA private key: " + err.Error())
	}

	// Parse CA private key
	caKeyBlock, _ := pem.Decode(caKeyData)
	if caKeyBlock == nil {
		return nil, errors.New("failed to parse CA private key")
	}

	// Try parsing PKCS#1 private key first
	var privateKey interface{}
	caKey, err := x509.ParsePKCS1PrivateKey(caKeyBlock.Bytes)
	if err == nil {
		privateKey = caKey
	} else {
		// If PKCS#1 parsing fails, try PKCS#8
		parsedKey, err := x509.ParsePKCS8PrivateKey(caKeyBlock.Bytes)
		if err != nil {
			// If PKCS#8 parsing fails, try ECDSA private key
			parsedECKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
			if err != nil {
				return nil, errors.New("failed to parse CA private key: " + err.Error())
			}
			privateKey = parsedECKey
		} else {
			// Check if parsed key is RSA or ECDSA
			if _, ok := parsedKey.(*rsa.PrivateKey); ok {
				privateKey = parsedKey
			} else if _, ok := parsedKey.(*ecdsa.PrivateKey); ok {
				privateKey = parsedKey
			} else {
				return nil, errors.New("unsupported private key type")
			}
		}
	}

	return &CA{
		Certificate: caCert,
		PrivateKey:  privateKey,
		CRLURL:      "", // Default: no CRL URL
	}, nil
}

// SetCRLURL sets the CRL distribution point URL
func (ca *CA) SetCRLURL(url string) {
	ca.CRLURL = url
}

// IssueCertificate issues a new certificate based on the given CSR. The optional
// notBefore/notAfter values (RFC3339) request a specific validity window; they are
// clamped to the CA certificate's own validity.
func (ca *CA) IssueCertificate(csr *x509.CertificateRequest, validityDays int, notBefore, notAfter string) ([]byte, error) {
	// Generate random serial number
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", err)
	}

	now := time.Now()
	nb := now
	na := now.AddDate(0, 0, validityDays)

	if notBefore != "" {
		if t, err := time.Parse(time.RFC3339, notBefore); err == nil {
			nb = t
		}
	}
	if notAfter != "" {
		if t, err := time.Parse(time.RFC3339, notAfter); err == nil {
			na = t
		}
	}
	if !na.After(nb) {
		na = nb.AddDate(0, 0, validityDays)
	}
	// Never issue beyond the CA certificate's own validity.
	if ca.Certificate.NotAfter.Before(na) {
		na = ca.Certificate.NotAfter
	}

	// Subject Key Identifier = SHA-1 of the DER-encoded public key (RFC 5280 4.2.1.2).
	pubDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %v", err)
	}
	ski := sha1.Sum(pubDER)

	// Create certificate template
	cert := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               csr.Subject,
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski[:],
		AuthorityKeyId:        ca.Certificate.SubjectKeyId,
	}

	// Copy SANs from CSR
	if csr.Subject.CommonName != "" {
		cert.Subject.CommonName = csr.Subject.CommonName
	}

	// Add DNS names as SANs
	if len(csr.DNSNames) > 0 {
		cert.DNSNames = csr.DNSNames
	}

	// Add IP addresses as SANs
	if len(csr.IPAddresses) > 0 {
		cert.IPAddresses = csr.IPAddresses
	}

	// Add CRL Distribution Points extension if CRL URL is configured
	if ca.CRLURL != "" {
		cert.CRLDistributionPoints = []string{ca.CRLURL}
	}

	// Create certificate
	certBytes, err := x509.CreateCertificate(rand.Reader, cert, ca.Certificate, csr.PublicKey, ca.PrivateKey)
	if err != nil {
		return nil, errors.New("failed to create certificate: " + err.Error())
	}

	// Encode leaf certificate to PEM
	leafPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certBytes,
	})

	// Encode CA certificate to PEM for the chain
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ca.Certificate.Raw,
	})

	// Combine leaf certificate and CA certificate to create full chain
	fullChain := append(leafPEM, caPEM...)

	return fullChain, nil
}
