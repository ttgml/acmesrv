package acme

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestValidateChallengeHostRejectsNonPublic ensures the HTTP-01 validator
// refuses to connect to loopback/private/link-local targets (SSRF protection).
func TestValidateChallengeHostRejectsNonPublic(t *testing.T) {
	nonPublic := []string{
		"localhost",
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // cloud metadata endpoint
	}
	for _, host := range nonPublic {
		if err := validateChallengeHost(host); err == nil {
			t.Errorf("expected validateChallengeHost(%q) to reject a non-public address", host)
		}
	}
}

// TestRateLimiterIsPerIdentifier ensures each identifier gets its own bucket,
// so one abusive client cannot exhaust the budget of everyone else.
func TestRateLimiterIsPerIdentifier(t *testing.T) {
	rl := NewRateLimiter(&RateLimitConfig{
		RequestsPerSecond: 0.001, // effectively no refill during the test
		BurstSize:         1,
		Enabled:           true,
	})

	if !rl.Allow("account:a") {
		t.Fatal("first request for account:a should be allowed")
	}
	if rl.Allow("account:a") {
		t.Fatal("second request for account:a should be rate limited")
	}
	if !rl.Allow("account:b") {
		t.Fatal("account:b must not be affected by account:a's usage")
	}
}

// TestOrderStatusTransitionAllowsRetry ensures a failed finalize can move the
// order back to "ready" instead of getting stuck in "processing".
func TestOrderStatusTransitionAllowsRetry(t *testing.T) {
	if !isValidOrderStatusTransition("processing", "ready") {
		t.Error("processing -> ready should be allowed so finalize can be retried")
	}
	if isValidOrderStatusTransition("valid", "ready") {
		t.Error("valid -> ready must not be allowed")
	}
}

// TestValidateDomainNameUnderscore verifies underscores are allowed inside a
// label but not at the start or end.
func TestValidateDomainNameUnderscore(t *testing.T) {
	svc := &Service{}

	valid := []string{
		"api_v2.example.com",
		"test_123.example.com",
		"user_name.example.com",
	}
	for _, d := range valid {
		if err := svc.validateDomainName(d); err != nil {
			t.Errorf("expected %q to be accepted, got: %v", d, err)
		}
	}

	invalid := []string{
		"_test.example.com",
		"test_.example.com",
		"test.-com.com",
		"test.com-.com",
	}
	for _, d := range invalid {
		if err := svc.validateDomainName(d); err == nil {
			t.Errorf("expected %q to be rejected", d)
		}
	}
}

// TestUpdateAccountKeyKeepsIDAndChangesKey verifies RFC 8555 key rollover:
// the account ID (kid) stays stable while the stored key is replaced, which
// makes the previous key unusable for authentication.
func TestUpdateAccountKeyKeepsIDAndChangesKey(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDatabase(filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("failed to create database: %v", err)
	}
	defer db.Close()

	svc := &Service{db: db}

	oldJWK := map[string]interface{}{"kty": "RSA", "n": "old-modulus", "e": "AQAB"}
	acct, err := svc.NewAccount(oldJWK, []string{}, true)
	if err != nil {
		t.Fatalf("failed to create account: %v", err)
	}
	oldID := acct.ID

	newJWK := map[string]interface{}{"kty": "RSA", "n": "new-modulus", "e": "AQAB"}
	if err := svc.UpdateAccountKey(oldID, newJWK); err != nil {
		t.Fatalf("failed to update account key: %v", err)
	}

	updated, err := svc.GetAccountByID(oldID)
	if err != nil {
		t.Fatalf("account ID should remain stable after key change: %v", err)
	}

	var stored map[string]interface{}
	if err := json.Unmarshal(updated.Key, &stored); err != nil {
		t.Fatalf("failed to parse stored key: %v", err)
	}
	if stored["n"] != "new-modulus" {
		t.Errorf("stored key was not updated, got n=%v", stored["n"])
	}
}
