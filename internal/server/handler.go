package server

import (
	"fmt"
	"net/http"
	"strings"

	"acmesrv/internal/server/handlers"
)

// Handler represents the HTTP handler for ACME requests
type Handler struct {
	handlers *handlers.HandlerGroup
	mux      *http.ServeMux
	Debug    bool
	CORS     bool
}

// NewHandler creates a new HTTP handler
func NewHandler(service handlers.Service, debug bool, cors bool, trustProxy bool) *Handler {
	handlersGroup := handlers.NewHandlerGroup(service, debug, trustProxy)
	h := &Handler{
		handlers: handlersGroup,
		mux:      http.NewServeMux(),
		Debug:    debug,
		CORS:     cors,
	}

	// Define routes
	h.mux.HandleFunc("/directory", h.handleDirectory)
	// ACME new nonce endpoint
	h.mux.HandleFunc("/new-nonce", h.handlers.HandleNewNonce)
	// ACME new account endpoint
	h.mux.HandleFunc("/new-account", h.handlers.HandleNewAccount)
	// Add account orders endpoint
	h.mux.HandleFunc("/account/", h.handleAccountRequests)
	// ACME new order endpoint
	h.mux.HandleFunc("/new-order", h.handlers.HandleNewOrder)
	// ACME order endpoints - 使用自定义处理器来区分GET和POST
	h.mux.HandleFunc("/order/", h.handleOrder)
	// ACME challenge endpoints
	h.mux.HandleFunc("/challenge/", h.handlers.HandleChallenge)
	// ACME certificate download endpoint
	h.mux.HandleFunc("/cert/", h.handlers.HandleCertificate)
	// ACME authorization endpoints
	h.mux.HandleFunc("/authz/", h.handlers.HandleAuthz)
	// ACME certificate revocation endpoint
	h.mux.HandleFunc("/revoke-cert", h.handlers.HandleRevokeCert)
	// ACME key change endpoint
	h.mux.HandleFunc("/key-change", h.handlers.HandleKeyChange)
	// HTTP-01 challenge validation endpoint
	h.mux.HandleFunc("/.well-known/acme-challenge/", h.handlers.HandleHTTP01Challenge)
	// CRL distribution point endpoint
	h.mux.HandleFunc("/crl", h.handlers.HandleCRL)

	return h
}

// ServeHTTP implements the http.Handler interface
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Set content type
	w.Header().Set("Content-Type", "application/json")

	// Set CORS headers if enabled
	if h.CORS {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	}

	// Set Access-Control-Expose-Headers header (required for ACME clients)
	w.Header().Set("Access-Control-Expose-Headers", "Link, Replay-Nonce, Location")

	// Handle OPTIONS requests
	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Call the underlying handler
	h.mux.ServeHTTP(w, r)
}

// handleDirectory handles the ACME directory endpoint
func (h *Handler) handleDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		h.handlers.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Get base URL
	baseURL := h.handlers.GetBaseURL(r)

	// Get directory
	directory := h.handlers.Service.Directory(baseURL)

	// Return directory
	h.handlers.RespondWithJSON(w, r, http.StatusOK, directory)
}

// handleAccountRequests handles account-related requests with method dispatch
func (h *Handler) handleAccountRequests(w http.ResponseWriter, r *http.Request) {
	// Check if this is an orders request
	if strings.HasSuffix(r.URL.Path, "/orders") {
		h.handleAccountOrders(w, r)
		return
	}

	// Otherwise, handle account update
	h.handlers.HandleAccount(w, r)
}

// handleAccountOrders handles the account orders endpoint
func (h *Handler) handleAccountOrders(w http.ResponseWriter, r *http.Request) {
	// This endpoint should use POST-as-GET
	if r.Method != "POST" {
		h.handlers.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract account ID from URL
	accountID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/account/"), "/orders")
	if accountID == "" {
		h.handlers.HandleError(w, r, http.StatusBadRequest, "Invalid account ID")
		return
	}

	// Parse JWS request
	jws, err := h.handlers.ParseJWSRequest(r)
	if err != nil {
		h.handlers.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Extract account ID from JWS to verify ownership
	jwsAccountID, err := h.handlers.GetAccountIDFromJWS(jws)
	if err != nil {
		h.handlers.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Verify account ownership
	if jwsAccountID != accountID {
		h.handlers.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Get orders for this account
	ordersList, err := h.handlers.Service.GetOrdersByAccountID(accountID)
	if err != nil {
		h.handlers.HandleError(w, r, http.StatusInternalServerError, "Failed to get orders")
		return
	}

	baseURL := h.handlers.GetBaseURL(r)
	orders := make([]string, 0, len(ordersList))
	for _, order := range ordersList {
		orders = append(orders, fmt.Sprintf("%s/order/%s", baseURL, order.ID))
	}

	// Generate new nonce
	nonce := h.handlers.Service.NewNonce()
	w.Header().Set("Replay-Nonce", nonce)

	// Return orders list
	h.handlers.RespondWithJSON(w, r, http.StatusOK, map[string]interface{}{
		"orders": orders,
	})
}

// handleOrder handles the ACME order endpoint with method dispatch
func (h *Handler) handleOrder(w http.ResponseWriter, r *http.Request) {
	// Check if this is a finalize request
	if strings.HasSuffix(r.URL.Path, "/finalize") {
		h.handlers.HandleFinalizeOrder(w, r)
		return
	}

	// Dispatch based on HTTP method
	switch r.Method {
	case "GET":
		h.handlers.HandleGetOrder(w, r)
	case "POST":
		h.handlers.HandleOrder(w, r)
	default:
		h.handlers.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
