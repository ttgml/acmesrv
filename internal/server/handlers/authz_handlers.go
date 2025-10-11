package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"acmesrv/internal/acme"
)

// HandleAuthz handles the ACME authorization endpoint
func (h *HandlerGroup) HandleAuthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" && r.Method != "GET" {
		h.HandleError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract authorization ID from URL
	authzID := strings.TrimPrefix(r.URL.Path, "/authz/")
	if authzID == "" || strings.Contains(authzID, "/") {
		h.HandleError(w, http.StatusBadRequest, "Invalid authorization ID")
		return
	}

	// For POST requests, parse JWS and extract account ID
	var accountID string
	var err error

	if r.Method == "POST" {
		// Parse JWS request
		jws, err := h.ParseJWSRequest(r)
		if err != nil {
			h.HandleError(w, http.StatusBadRequest, err.Error())
			return
		}

		// Extract account ID from JWS
		accountID, err = h.GetAccountIDFromJWS(jws)
		if err != nil {
			h.HandleError(w, http.StatusUnauthorized, err.Error())
			return
		}
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] Authorization request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		if accountID != "" {
			log.Printf("[DEBUG] Account ID: %s", accountID)
		}
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)

	// Extract order ID from authzID
	// Assuming authzID format is orderID-randomString
	parts := strings.Split(authzID, "-")
	if len(parts) < 2 {
		h.HandleError(w, http.StatusBadRequest, "Invalid authorization ID format")
		return
	}
	orderID := parts[0]

	// Get order to verify it exists
	// Using GetOrderByID from helper functions
	order, err := h.GetOrderByID(orderID)
	if err != nil {
		h.HandleError(w, http.StatusNotFound, "Order not found")
		return
	}

	// If account ID is provided (POST request), verify ownership
	if accountID != "" && order.AccountID != accountID {
		h.HandleError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Find the identifier for this authorization
	var identifier acme.Identifier
	if len(order.Identifiers) > 0 {
		identifier = order.Identifiers[0]
	}

	// Create HTTP-01 challenge
	// Service.CreateChallenge only takes 2 parameters
	challenge, err := h.Service.CreateChallenge(orderID, "http-01")
	if err != nil {
		h.HandleError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Prepare authorization response
	baseURL := h.GetBaseURL(r)
	authzResponse := map[string]interface{}{
		"status":     "pending",
		"expires":    time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"identifier": identifier,
		"challenges": []map[string]interface{}{{
			"type":   challenge.Type,
			"status": challenge.Status,
			"token":  challenge.Token,
			"url":    fmt.Sprintf("%s/challenge/%s", baseURL, challenge.ID),
		}},
		"wildcard": false,
	}

	// Return authorization details
	h.RespondWithJSON(w, http.StatusOK, authzResponse)
}
