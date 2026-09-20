package acme

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// GenerateAccountID generates an account ID based on the JWK thumbprint
// as specified in RFC 7638 (JSON Web Key Thumbprint)
func (s *Service) GenerateAccountID(jwk map[string]interface{}) (string, error) {
	// Create canonical JWK for thumbprint calculation
	// According to RFC 7638, we need specific fields in sorted order
	canonicalJWK := make(map[string]interface{})

	// Extract required fields based on key type
	if kty, ok := jwk["kty"].(string); ok {
		canonicalJWK["kty"] = kty

		switch kty {
		case "RSA":
			// For RSA: e, n parameters
			if e, ok := jwk["e"].(string); ok {
				canonicalJWK["e"] = e
			}
			if n, ok := jwk["n"].(string); ok {
				canonicalJWK["n"] = n
			}
		case "EC":
			// For EC: crv, x, y parameters
			if crv, ok := jwk["crv"].(string); ok {
				canonicalJWK["crv"] = crv
			}
			if x, ok := jwk["x"].(string); ok {
				canonicalJWK["x"] = x
			}
			if y, ok := jwk["y"].(string); ok {
				canonicalJWK["y"] = y
			}
		default:
			return "", fmt.Errorf("unsupported key type: %s", kty)
		}
	} else {
		return "", fmt.Errorf("missing kty field in JWK")
	}

	// Sort keys and create canonical JSON
	keys := make([]string, 0, len(canonicalJWK))
	for k := range canonicalJWK {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Build canonical JSON with sorted keys
	var buf strings.Builder
	buf.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString(fmt.Sprintf(`"%s":`, k))

		// Write value based on type
		switch v := canonicalJWK[k].(type) {
		case string:
			buf.WriteString(fmt.Sprintf(`"%s"`, v))
		default:
			jsonValue, _ := json.Marshal(v)
			buf.Write(jsonValue)
		}
	}
	buf.WriteString("}")

	// Calculate SHA-256 thumbprint
	hash := sha256.Sum256([]byte(buf.String()))

	// Return base64url-encoded thumbprint as account ID
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}

// generateKeyAuthorization generates the key authorization for a challenge
// According to ACME protocol, key authorization = token + "." + JWK thumbprint
func generateKeyAuthorization(token string, jwk map[string]interface{}) (string, error) {
	// Generate JWK thumbprint using the same logic as GenerateAccountID
	canonicalJWK := make(map[string]interface{})

	// Extract required fields based on key type
	if kty, ok := jwk["kty"].(string); ok {
		canonicalJWK["kty"] = kty

		switch kty {
		case "RSA":
			// For RSA: e, n parameters
			if e, ok := jwk["e"].(string); ok {
				canonicalJWK["e"] = e
			}
			if n, ok := jwk["n"].(string); ok {
				canonicalJWK["n"] = n
			}
		case "EC":
			// For EC: crv, x, y parameters
			if crv, ok := jwk["crv"].(string); ok {
				canonicalJWK["crv"] = crv
			}
			if x, ok := jwk["x"].(string); ok {
				canonicalJWK["x"] = x
			}
			if y, ok := jwk["y"].(string); ok {
				canonicalJWK["y"] = y
			}
		default:
			return "", fmt.Errorf("unsupported key type: %s", kty)
		}
	} else {
		return "", fmt.Errorf("missing kty field in JWK")
	}

	// Sort keys and create canonical JSON
	keys := make([]string, 0, len(canonicalJWK))
	for k := range canonicalJWK {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Build canonical JSON with sorted keys
	var buf strings.Builder
	buf.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString(fmt.Sprintf(`"%s":`, k))

		// Write value based on type
		switch v := canonicalJWK[k].(type) {
		case string:
			buf.WriteString(fmt.Sprintf(`"%s"`, v))
		default:
			jsonValue, _ := json.Marshal(v)
			buf.Write(jsonValue)
		}
	}
	buf.WriteString("}")

	// Calculate SHA-256 thumbprint
	hash := sha256.Sum256([]byte(buf.String()))
	thumbprint := base64.RawURLEncoding.EncodeToString(hash[:])

	// Return key authorization: token + "." + thumbprint
	return token + "." + thumbprint, nil
}

// generateRandomString generates a cryptographically secure random string
func generateRandomString(length int) string {
	const letters = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
	result := make([]byte, length)
	for i := range result {
		num, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		result[i] = letters[num.Int64()]
	}
	return string(result)
}
