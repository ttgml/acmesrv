package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"acmesrv/internal/acme"
)

// HandleAuthz handles the ACME authorization endpoint
func (h *HandlerGroup) HandleAuthz(w http.ResponseWriter, r *http.Request) {
	// ACME客户端使用POST-as-GET方法获取授权详情
	if r.Method != "POST" {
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

	// Get authorization from database
	log.Printf("[DEBUG-AUTHZ] Getting authorization from database: %s", authzID)
	authz, err := h.Service.GetAuthorizationByID(authzID)
	if err != nil {
		log.Printf("[DEBUG-AUTHZ] Failed to get authorization: %v", err)
		h.HandleError(w, r, http.StatusNotFound, "Authorization not found")
		return
	}
	log.Printf("[DEBUG-AUTHZ] Got authorization: %+v", authz)

	// Get order to verify it exists
	log.Printf("[DEBUG-AUTHZ] Getting order: %s", authz.OrderID)
	order, err := h.GetOrderByID(authz.OrderID)
	if err != nil {
		log.Printf("[DEBUG-AUTHZ] Failed to get order: %v", err)
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}
	log.Printf("[DEBUG-AUTHZ] Got order: %+v", order)

	// If account ID is provided (POST request), verify ownership
	if accountID != "" && order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Set Link header for "up" relation pointing to the order
	baseURL := h.GetBaseURL(r)
	orderURL := fmt.Sprintf("%s/order/%s", baseURL, authz.OrderID)
	w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"up\"", orderURL))

	// Get all challenges for this authorization
	allChallenges, err := h.Service.GetChallengesByOrderID(authz.OrderID)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, err.Error())
		return
	}

	// Filter challenges to only include those for this specific identifier
	// Find the identifier index for this authorization
	identifierIndex := -1
	for i, identifier := range order.Identifiers {
		if identifier.Type == authz.Identifier.Type && identifier.Value == authz.Identifier.Value {
			identifierIndex = i
			break
		}
	}

	if identifierIndex == -1 {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to find identifier index")
		return
	}

	// Filter challenges to only include those for this specific authorization index
	var challenges []*acme.Challenge
	for _, challenge := range allChallenges {
		if challenge.IdentifierIndex == identifierIndex {
			challenges = append(challenges, challenge)
		}
	}

	// If no challenges exist for this authorization, create appropriate challenges
	if len(challenges) == 0 {
		// Check if this is a wildcard domain
		isWildcard := strings.HasPrefix(authz.Identifier.Value, "*.")

		if isWildcard {
			// For wildcard domains, only DNS-01 challenge is allowed
			challenge, err := h.Service.CreateChallenge(authz.OrderID, "dns-01", identifierIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, challenge)
		} else {
			// For regular domains, create both HTTP-01 and DNS-01 challenges
			httpChallenge, err := h.Service.CreateChallenge(authz.OrderID, "http-01", identifierIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, httpChallenge)

			dnsChallenge, err := h.Service.CreateChallenge(authz.OrderID, "dns-01", identifierIndex)
			if err != nil {
				h.HandleError(w, r, http.StatusInternalServerError, err.Error())
				return
			}
			challenges = append(challenges, dnsChallenge)
		}

		// If skip mode is enabled, automatically validate challenges
		if h.Debug {
			log.Printf("[DEBUG-AUTHZ] Created %d challenges for authorization %s", len(challenges), authzID)
		}

		// Auto-validate challenges in skip mode
		for _, challenge := range challenges {
			// Check if this challenge type should be skipped
			shouldSkip := false
			if challenge.Type == "http-01" && h.Service.ShouldSkipHTTP01() {
				shouldSkip = true
				if h.Debug {
					log.Printf("[DEBUG-AUTHZ] Auto-validating HTTP-01 challenge %s (skip mode enabled)", challenge.ID)
				}
			} else if challenge.Type == "dns-01" && h.Service.ShouldSkipDNS01() {
				shouldSkip = true
				if h.Debug {
					log.Printf("[DEBUG-AUTHZ] Auto-validating DNS-01 challenge %s (skip mode enabled)", challenge.ID)
				}
			}

			if shouldSkip {
				// Validate the challenge
				_, err := h.Service.ValidateChallenge(challenge.ID)
				if err != nil {
					log.Printf("[ERROR-AUTHZ] Failed to auto-validate challenge %s: %v", challenge.ID, err)
				} else if h.Debug {
					log.Printf("[DEBUG-AUTHZ] Challenge %s validation initiated", challenge.ID)
				}
			}
		}
	}

	// Prepare challenges array for response
	challengesArray := make([]map[string]interface{}, len(challenges))
	for i, challenge := range challenges {
		challengeMap := map[string]interface{}{
			"type":   challenge.Type,
			"status": challenge.Status,
			"token":  challenge.Token,
			"url":    fmt.Sprintf("%s/challenge/%s", baseURL, challenge.ID),
		}

		// Add validation timestamp if available and status is valid
		if challenge.Status == "valid" && challenge.ValidatedAt != "" {
			challengeMap["validated"] = challenge.ValidatedAt
		}

		// Add error if challenge is invalid
		if challenge.Status == "invalid" && challenge.Error != nil {
			challengeMap["error"] = challenge.Error
		}

		challengesArray[i] = challengeMap
	}

	// For wildcard domains, the identifier in the response should not include the "*." prefix
	responseIdentifier := authz.Identifier
	if strings.HasPrefix(authz.Identifier.Value, "*.") {
		responseIdentifier = acme.Identifier{
			Type:  authz.Identifier.Type,
			Value: authz.Identifier.Value[2:], // Remove "*." prefix
		}
	}

	// Prepare authorization response
	log.Printf("[DEBUG-AUTHZ] Preparing authorization response")
	authzResponse := map[string]interface{}{
		"status":     authz.Status,
		"expires":    authz.Expires,
		"identifier": responseIdentifier,
		"challenges": challengesArray,
		"wildcard":   strings.HasPrefix(authz.Identifier.Value, "*."),
	}

	// Return authorization details
	log.Printf("[DEBUG-AUTHZ] Sending authorization response")
	h.RespondWithJSON(w, r, http.StatusOK, authzResponse)
	log.Printf("[DEBUG-AUTHZ] Authorization response sent successfully")
}
