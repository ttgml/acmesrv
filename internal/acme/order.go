package acme

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NewOrder creates a new certificate order
func (s *Service) NewOrder(accountID string, identifiers []Identifier, notBefore, notAfter string) (*Order, error) {
	// Check if account exists in database
	if _, err := s.db.GetAccountByID(accountID); err != nil {
		return nil, errors.New("account not found")
	}

	// Validate all identifiers
	seen := make(map[string]bool) // 用于检测重复标识符
	for i, identifier := range identifiers {
		if identifier.Type == "dns" {
			// 转换为小写进行重复检测（域名不区分大小写）
			lowerValue := strings.ToLower(identifier.Value)
			if seen[lowerValue] {
				return nil, fmt.Errorf("identifier %d: duplicate domain '%s'", i, identifier.Value)
			}
			seen[lowerValue] = true

			if err := s.validateDomainName(identifier.Value); err != nil {
				return nil, fmt.Errorf("identifier %d: %v", i, err)
			}
		} else if identifier.Type == "ip" {
			// Validate IP address
			if seen[identifier.Value] {
				return nil, fmt.Errorf("identifier %d: duplicate IP address '%s'", i, identifier.Value)
			}
			seen[identifier.Value] = true

			if err := s.validateIPAddress(identifier.Value); err != nil {
				return nil, fmt.Errorf("identifier %d: %v", i, err)
			}
		} else {
			return nil, fmt.Errorf("identifier %d: unsupported type '%s', only 'dns' and 'ip' are supported", i, identifier.Type)
		}
	}

	// Generate order ID
	orderID := generateRandomString(16)

	// Create new order
	order := &Order{
		ID:          orderID,
		AccountID:   accountID,
		Status:      "pending",
		Identifiers: identifiers,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		Expires:     time.Now().Add(7 * 24 * time.Hour), // 7天过期
	}

	// Store order in database
	if err := s.db.SaveOrder(order); err != nil {
		return nil, fmt.Errorf("failed to save order to database: %v", err)
	}

	return order, nil
}

// UpdateOrderStatus updates the status of an order with proper validation
func (s *Service) UpdateOrderStatus(orderID string, newStatus string) error {
	// Validate status transition
	validStatuses := map[string]bool{
		"pending":    true,
		"ready":      true,
		"processing": true,
		"valid":      true,
		"invalid":    true,
	}

	if !validStatuses[newStatus] {
		return fmt.Errorf("invalid order status: %s", newStatus)
	}

	// Get order from database
	order, err := s.db.GetOrderByID(orderID)
	if err != nil {
		return fmt.Errorf("order not found: %v", err)
	}

	// Validate status transition
	if !isValidOrderStatusTransition(order.Status, newStatus) {
		return fmt.Errorf("invalid status transition from %s to %s", order.Status, newStatus)
	}

	// Update order status
	order.Status = newStatus

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return fmt.Errorf("failed to update order status: %v", err)
	}

	return nil
}

// FinalizeOrder finalizes an order and issues a certificate
func (s *Service) FinalizeOrder(orderID string, csr []byte) (string, error) {
	// Check if order exists in database
	order, err := s.db.GetOrderByID(orderID)
	if err != nil || order == nil {
		return "", errors.New("order not found")
	}

	// Check if order is ready
	if order.Status != "ready" {
		return "", errors.New("order is not ready")
	}

	// Parse and validate the CSR BEFORE mutating the order status, so an invalid
	// CSR does not leave the order permanently stuck in "processing".
	x509csr, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return "", errors.New("invalid CSR: " + err.Error())
	}

	// Verify CSR
	if err := x509csr.CheckSignature(); err != nil {
		return "", errors.New("CSR signature verification failed: " + err.Error())
	}

	// 验证CSR中的域名与订单中的标识符匹配
	if err := s.validateCSRAgainstOrder(x509csr, order); err != nil {
		return "", fmt.Errorf("CSR validation failed: %v", err)
	}

	// Update order status to processing (per RFC 8555 Section 7.4)
	if err := s.UpdateOrderStatus(orderID, "processing"); err != nil {
		return "", fmt.Errorf("failed to update order status to processing: %v", err)
	}

	// Issue certificate
	certPEM, err := s.ca.IssueCertificate(x509csr, s.certValidityDays, order.NotBefore, order.NotAfter)
	if err != nil {
		// Revert to "ready" so the client can retry finalization.
		_ = s.UpdateOrderStatus(orderID, "ready")
		return "", err
	}

	// Parse certificate to extract serial number
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("failed to decode issued certificate")
	}

	issuedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse issued certificate: %v", err)
	}

	// Save certificate to database with serial number and status
	certificate := &Certificate{
		ID:             orderID, // Use order ID as certificate ID
		OrderID:        orderID,
		CertificatePEM: certPEM,
		SerialNumber:   issuedCert.SerialNumber.String(),
		Status:         "valid",
		CreatedAt:      time.Now(),
	}

	if err := s.db.SaveCertificate(certificate); err != nil {
		_ = s.UpdateOrderStatus(orderID, "ready")
		return "", fmt.Errorf("failed to save certificate to database: %v", err)
	}

	// Update order status to valid (using UpdateOrderStatus for proper validation)
	if err := s.UpdateOrderStatus(orderID, "valid"); err != nil {
		return "", fmt.Errorf("failed to update order status: %v", err)
	}

	// Get updated order to set certificate URL
	order, err = s.db.GetOrderByID(orderID)
	if err != nil {
		return "", fmt.Errorf("failed to get updated order: %v", err)
	}
	order.CertURL = orderID // Use order ID as certificate reference

	// Update order in database
	if err := s.db.SaveOrder(order); err != nil {
		return "", fmt.Errorf("failed to update order in database: %v", err)
	}

	return orderID, nil
}

// GetOrderByID returns an order by its ID
func (s *Service) GetOrderByID(id string) (*Order, error) {
	// Get order from database
	order, err := s.db.GetOrderByID(id)
	if err != nil {
		return nil, fmt.Errorf("failed to get order: %v", err)
	}
	if order == nil {
		return nil, errors.New("order not found")
	}
	return order, nil
}

// GetOrdersByAccountID returns all orders belonging to an account
func (s *Service) GetOrdersByAccountID(accountID string) ([]*Order, error) {
	return s.db.GetOrdersByAccountID(accountID)
}

// isValidOrderStatusTransition validates if a status transition is allowed
func isValidOrderStatusTransition(fromStatus, toStatus string) bool {
	// Define allowed transitions
	allowedTransitions := map[string][]string{
		"pending":    {"ready", "invalid"},
		"ready":      {"processing", "invalid"},
		"processing": {"valid", "invalid", "ready"},
		"valid":      {}, // Terminal state
		"invalid":    {}, // Terminal state
	}

	allowed, exists := allowedTransitions[fromStatus]
	if !exists {
		return false
	}

	for _, status := range allowed {
		if status == toStatus {
			return true
		}
	}

	return false
}
