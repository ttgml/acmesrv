package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// HandleChallenge handles the ACME challenge endpoint for updating challenge status
func (h *HandlerGroup) HandleChallenge(w http.ResponseWriter, r *http.Request) {
	// ACME客户端使用POST-as-GET方法获取挑战详情
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract challenge ID from URL
	challengeID := strings.TrimPrefix(r.URL.Path, "/challenge/")
	if challengeID == "" || strings.Contains(challengeID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid challenge ID")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Rate limiting check - use account ID or IP as identifier
	clientIdentifier := h.getClientIdentifier(r, jws)
	allowed, retryAfter := h.Service.CheckRateLimitWithRetry(clientIdentifier)
	if !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
		h.HandleError(w, r, http.StatusTooManyRequests, fmt.Sprintf("Rate limit exceeded. Please retry after %d seconds", retryAfter))
		return
	}

	// Debug logging for challenge request
	if h.Debug {
		log.Printf("[DEBUG] Challenge request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Challenge ID: %s", challengeID)
		// Log JWS payload in a pretty format
		if payload, ok := jws["payload"]; ok {
			payloadJSON, _ := json.MarshalIndent(payload, "", "  ")
			log.Printf("[DEBUG] JWS payload: %s", string(payloadJSON))
		}
	}

	// Authenticate the request and verify ownership before starting validation.
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	pendingChallenge, err := h.Service.GetChallengeByID(challengeID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, "Challenge not found")
		return
	}

	order, err := h.Service.GetOrderByID(pendingChallenge.OrderID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}
	if order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Validate challenge - it only returns error, not the challenge itself
	challenge, err := h.Service.ValidateChallenge(challengeID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, err.Error())
		return
	}

	// Prepare challenge response with actual challenge data
	baseURL := h.GetBaseURL(r)
	challengeResponse := map[string]interface{}{
		"type":   challenge.Type,
		"status": challenge.Status,
		"token":  challenge.Token,
		"url":    fmt.Sprintf("%s/challenge/%s", baseURL, challengeID),
	}

	// Add validation timestamp if available and status is valid
	if challenge.Status == "valid" && challenge.ValidatedAt != "" {
		challengeResponse["validated"] = challenge.ValidatedAt
	}

	// Add error if challenge is invalid
	if challenge.Status == "invalid" && challenge.Error != nil {
		challengeResponse["error"] = challenge.Error
	}

	// Set Link header for "up" relation pointing to the authorization
	// Get the authorization for this challenge
	authzList, err := h.Service.GetAuthorizationsByOrderID(challenge.OrderID)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to get authorization")
		return
	}

	// Find the authorization that matches the challenge's identifier index
	var authzID string
	for _, authz := range authzList {
		order, getOrderErr := h.Service.GetOrderByID(challenge.OrderID)
		if getOrderErr != nil {
			continue
		}
		if challenge.IdentifierIndex >= 0 && challenge.IdentifierIndex < len(order.Identifiers) {
			if authz.Identifier.Type == order.Identifiers[challenge.IdentifierIndex].Type &&
				authz.Identifier.Value == order.Identifiers[challenge.IdentifierIndex].Value {
				authzID = authz.ID
				break
			}
		}
	}

	if authzID != "" {
		authzURL := fmt.Sprintf("%s/authz/%s", baseURL, authzID)
		w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"up\"", authzURL))
	}

	// Return challenge details
	h.RespondWithJSON(w, r, http.StatusOK, challengeResponse)
}

// HandleHTTP01Challenge handles the HTTP-01 challenge validation requests
func (h *HandlerGroup) HandleHTTP01Challenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract token from URL path
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if token == "" {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid token")
		return
	}

	// Debug logging
	if h.Debug {
		log.Printf("[DEBUG] HTTP-01 challenge validation request received")
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Token: %s", token)
	}

	// Get challenge by token from database
	challenge, err := h.Service.GetChallengeByToken(token)
	if err != nil {
		log.Printf("[ERROR] Failed to get challenge by token %s: %v", token, err)
		h.HandleError(w, r, http.StatusNotFound, "Challenge not found")
		return
	}

	// Return the key authorization
	if challenge.KeyAuthorization != "" {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(challenge.KeyAuthorization))
		return
	}

	// If key authorization is empty, return 404
	h.HandleError(w, r, http.StatusNotFound, "Challenge key authorization not found")
}
