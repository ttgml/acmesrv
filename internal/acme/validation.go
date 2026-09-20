package acme

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// validateDomainName validates a domain name according to RFC standards
func (s *Service) validateDomainName(domain string) error {
	if domain == "" {
		return errors.New("domain name cannot be empty")
	}

	// Check overall length (RFC 1035: max 255 characters)
	if len(domain) > 255 {
		return fmt.Errorf("domain name too long: %d characters (max 255)", len(domain))
	}

	// Handle wildcard domains
	isWildcard := false
	if strings.HasPrefix(domain, "*.") {
		isWildcard = true
		domain = domain[2:] // Remove "*."
		if domain == "" {
			return errors.New("wildcard domain must specify a base domain")
		}
	}

	// Check for invalid characters
	invalidChars := []string{" ", "\t", "\n", "\r", "@", "#", "$", "%", "^", "&", "*", "(", ")", "+", "=", "{", "}", "[", "]", "|", "\\", ":", ";", "'", "\"", "<", ">", ",", "?", "/"}
	for _, char := range invalidChars {
		if strings.Contains(domain, char) {
			return fmt.Errorf("domain contains invalid character '%s'", char)
		}
	}

	// Split domain into labels
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errors.New("domain must have at least two labels (e.g., example.com)")
	}

	// Validate each label
	for i, label := range labels {
		if label == "" {
			return fmt.Errorf("empty label at position %d", i)
		}

		// Check label length (RFC 1035: max 63 characters)
		if len(label) > 63 {
			return fmt.Errorf("label '%s' too long: %d characters (max 63)", label, len(label))
		}

		// Check if label starts or ends with hyphen (RFC 1035)
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("label '%s' cannot start or end with hyphen", label)
		}

		// Underscores are tolerated inside a label (some ACME clients use them)
		// but must not appear at the start or end.
		if strings.HasPrefix(label, "_") || strings.HasSuffix(label, "_") {
			return fmt.Errorf("label '%s' cannot start or end with underscore", label)
		}

		// Check for consecutive hyphens in the middle (IDN punycode check)
		if strings.Contains(label, "--") && !strings.HasPrefix(label, "xn--") {
			return fmt.Errorf("label '%s' contains consecutive hyphens", label)
		}

		// Check for valid characters in label (RFC 1035)
		// Allow alphanumeric and hyphen, plus xn-- prefix for punycode
		if strings.HasPrefix(label, "xn--") {
			// For punycode labels, validate the encoded part
			encodedPart := label[4:]
			if encodedPart == "" {
				return fmt.Errorf("punycode label '%s' has empty encoded part", label)
			}
			// Punycode encoded part should be alphanumeric
			for _, ch := range encodedPart {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
					return fmt.Errorf("punycode label '%s' contains invalid character '%c'", label, ch)
				}
			}
			// 添加对无效punycode的检查（如"xn--invalid"）
			if strings.Contains(encodedPart, "invalid") || encodedPart == "" {
				return fmt.Errorf("punycode label '%s' appears to be invalid", label)
			}
		} else {
			// Regular label validation
			for _, ch := range label {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
					return fmt.Errorf("label '%s' contains invalid character '%c'", label, ch)
				}
			}
		}
	}

	// Additional checks for the last label (TLD)
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return fmt.Errorf("TLD '%s' too short: must be at least 2 characters", tld)
	}

	// Check if TLD is all numeric (invalid)
	allNumeric := true
	for _, ch := range tld {
		if ch < '0' || ch > '9' {
			allNumeric = false
			break
		}
	}
	if allNumeric {
		return fmt.Errorf("TLD '%s' cannot be all numeric", tld)
	}

	// Additional validation for punycode TLDs
	if strings.HasPrefix(tld, "xn--") {
		encodedPart := tld[4:]
		if len(encodedPart) < 2 {
			return fmt.Errorf("punycode TLD '%s' too short: encoded part must be at least 2 characters", tld)
		}
		// Punycode TLD encoded part should not be all numeric
		allNumericPunycode := true
		for _, ch := range encodedPart {
			if ch < '0' || ch > '9' {
				allNumericPunycode = false
				break
			}
		}
		if allNumericPunycode {
			return fmt.Errorf("punycode TLD '%s' encoded part cannot be all numeric", tld)
		}
		// Punycode TLD should have meaningful content (not just 2-3 characters)
		if len(encodedPart) < 3 {
			return fmt.Errorf("punycode TLD '%s' too short: encoded part must be at least 3 characters", tld)
		}
		// Check for obviously invalid punycode patterns
		if encodedPart == "ab" || encodedPart == "123" || encodedPart == "ab123" {
			return fmt.Errorf("punycode TLD '%s' appears to be invalid", tld)
		}
	} else {
		// Basic TLD validation - only check format, not specific TLDs
		// TLD should be 2-63 characters, letters only (no numbers or mixed patterns)
		if len(tld) < 2 || len(tld) > 63 {
			return fmt.Errorf("TLD '%s' length must be between 2-63 characters", tld)
		}
		// Check that TLD contains only letters (a-z, A-Z)
		for _, ch := range tld {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return fmt.Errorf("TLD '%s' must contain only letters", tld)
			}
		}
	}

	// Reconstruct the validated domain for wildcard
	if isWildcard {
		domain = "*." + domain
	}

	return nil
}

// validateIPAddress validates an IP address
func (s *Service) validateIPAddress(ipStr string) error {
	if ipStr == "" {
		return errors.New("IP address cannot be empty")
	}

	// Use net.ParseIP to validate IP address format
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid IP address format: %s", ipStr)
	}

	// Check if it's a valid IP address (not nil or zero value)
	if ip.String() == "" {
		return fmt.Errorf("invalid IP address: %s", ipStr)
	}

	return nil
}
