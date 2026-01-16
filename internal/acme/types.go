package acme

import (
	"time"
)

// Account represents an ACME account
type Account struct {
	ID        string   `json:"id"`
	Key       []byte   `json:"key"`
	Contact   []string `json:"contact"`
	Status    string   `json:"status"`
	Orders    string   `json:"orders,omitempty"`
	CreatedAt string   `json:"created_at"`
}

// Identifier represents an ACME identifier
// 根据ACME协议，标识符应该包含type和value两个字段
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Order represents an ACME certificate order
type Order struct {
	ID          string       `json:"id"`
	AccountID   string       `json:"account_id"`
	Status      string       `json:"status"`
	Identifiers []Identifier `json:"identifiers"`
	NotBefore   string       `json:"not_before"`
	NotAfter    string       `json:"not_after"`
	CertURL     string       `json:"cert_url"`
	Expires     time.Time    `json:"expires"`
}

// Authorization represents an ACME authorization
type Authorization struct {
	ID         string       `json:"id"`
	OrderID    string       `json:"order_id"`
	Identifier Identifier   `json:"identifier"`
	Status     string       `json:"status"`
	Expires    string       `json:"expires"`
	Challenges []*Challenge `json:"challenges"`
	Wildcard   bool         `json:"wildcard"`
}

// Challenge represents an ACME challenge
type Challenge struct {
	ID               string                 `json:"id"`
	OrderID          string                 `json:"order_id"`
	Type             string                 `json:"type"`
	Token            string                 `json:"token"`
	Status           string                 `json:"status"`
	ValidatedAt      string                 `json:"validated_at"`
	KeyAuthorization string                 `json:"key_authorization,omitempty"`
	IdentifierIndex  int                    `json:"identifier_index,omitempty"`
	Error            map[string]interface{} `json:"error,omitempty"`
}
