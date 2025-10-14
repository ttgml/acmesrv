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
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract authorization ID from URL
	authzID := strings.TrimPrefix(r.URL.Path, "/authz/")
	if authzID == "" || strings.Contains(authzID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid authorization ID")
		return
	}

	// For POST requests, parse JWS and extract account ID
	var accountID string
	var err error

	if r.Method == "POST" {
		// Parse JWS request
		jws, err := h.ParseJWSRequest(r)
		if err != nil {
			h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
		}

		// Extract account ID from JWS
		accountID, err = h.GetAccountIDFromJWS(jws)
		if err != nil {
			h.HandleError(w, r, http.StatusUnauthorized, err.Error())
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

	// Extract order ID and authorization index from authzID
	// Assuming authzID format is orderID-index
	lastDashIndex := strings.LastIndex(authzID, "-")
	if lastDashIndex == -1 {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid authorization ID format")
		return
	}
	orderID := authzID[:lastDashIndex]
	authzIndexStr := authzID[lastDashIndex+1:]
	
	// Parse authorization index
	var authzIndex int
	if _, err := fmt.Sscanf(authzIndexStr, "%d", &authzIndex); err != nil {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid authorization index format")
		return
	}

	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)

	// Set Link header for "up" relation pointing to the order
	baseURL := h.GetBaseURL(r)
	orderURL := fmt.Sprintf("%s/order/%s", baseURL, orderID)
	w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"up\"", orderURL))

	// Get order to verify it exists
	// Using GetOrderByID from helper functions
	order, err := h.GetOrderByID(orderID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}

	// If account ID is provided (POST request), verify ownership
	if accountID != "" && order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Find the identifier for this authorization based on the index
	var identifier acme.Identifier
	if authzIndex >= 0 && authzIndex < len(order.Identifiers) {
		identifier = order.Identifiers[authzIndex]
	} else {
		h.HandleError(w, r, http.StatusBadRequest, "Authorization index out of range")
		return
	}

	// Get all challenges for this order
	allChallenges, err := h.Service.GetChallengesByOrderID(orderID)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, err.Error())
		return
	}

	// Filter challenges to only include those for this specific authorization index
	var challenges []*acme.Challenge
	for _, challenge := range allChallenges {
		if challenge.IdentifierIndex == authzIndex {
			challenges = append(challenges, challenge)
		}
	}

	// If no challenges exist for this authorization, create appropriate challenges
	if len(challenges) == 0 {
		// Check if this is a wildcard domain
		isWildcard := strings.HasPrefix(identifier.Value, "*.")
		
		if isWildcard {
			// For wildcard domains, only DNS-01 challenge is allowed
			challenge, err := h.Service.CreateChallenge(orderID, "dns-01", authzIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, challenge)
		} else {
			// For regular domains, create both HTTP-01 and DNS-01 challenges
			httpChallenge, err := h.Service.CreateChallenge(orderID, "http-01", authzIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, httpChallenge)
			
			dnsChallenge, err := h.Service.CreateChallenge(orderID, "dns-01", authzIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, dnsChallenge)
		}
	}

	// Determine authorization status based on challenges
	authzStatus := "pending"
	hasInvalid := false
	for _, challenge := range challenges {
		if challenge.Status == "valid" {
			authzStatus = "valid"
			break
		} else if challenge.Status == "invalid" {
			hasInvalid = true
		}
	}
	// If no valid challenges but has invalid ones, set status to invalid
	if authzStatus == "pending" && hasInvalid {
		authzStatus = "invalid"
	}

	// Prepare challenges array for response
	challengesArray := make([]map[string]interface{}, len(challenges))
	for i, challenge := range challenges {
		challengesArray[i] = map[string]interface{}{
			"type":   challenge.Type,
			"status": challenge.Status,
			"token":  challenge.Token,
			"url":    fmt.Sprintf("%s/challenge/%s", baseURL, challenge.ID),
		}
	}

	// For wildcard domains, the identifier in the response should not include the "*." prefix
	responseIdentifier := identifier
	if strings.HasPrefix(identifier.Value, "*.") {
		responseIdentifier = acme.Identifier{
			Type:  identifier.Type,
			Value: identifier.Value[2:], // Remove "*." prefix
		}
	}

	// Prepare authorization response
	authzResponse := map[string]interface{}{
		"status":     authzStatus,
		"expires":    time.Now().Add(DefaultAuthzExpiration).Format(time.RFC3339),
		"identifier": responseIdentifier,
		"challenges": challengesArray,
		"wildcard": strings.HasPrefix(identifier.Value, "."),
	}

	// Return authorization details
	h.RespondWithJSON(w, r, http.StatusOK, authzResponse)
}
