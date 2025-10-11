package server

import (
	"net/http"

	"acmesrv/internal/server/handlers"
)

// Handler represents the HTTP handler for ACME requests
type Handler struct {
	handlers *handlers.HandlerGroup
	mux      *http.ServeMux
	Debug    bool
}

// NewHandler creates a new HTTP handler
func NewHandler(service handlers.Service, debug bool) *Handler {
	handlersGroup := handlers.NewHandlerGroup(service, debug)
	h := &Handler{
		handlers: handlersGroup,
		mux:      http.NewServeMux(),
		Debug:    debug,
	}

	// Define routes
	h.mux.HandleFunc("/directory", h.handleDirectory)
	// ACME new nonce endpoint
	h.mux.HandleFunc("/new-nonce", h.handlers.HandleNewNonce)
	// ACME new account endpoint
	h.mux.HandleFunc("/new-account", h.handlers.HandleNewAccount)
	// ACME account endpoints
	h.mux.HandleFunc("/account/", h.handlers.HandleAccount)
	// ACME new order endpoint
	h.mux.HandleFunc("/new-order", h.handlers.HandleNewOrder)
	// ACME order endpoints
	h.mux.HandleFunc("/order/", h.handlers.HandleOrder)
	// ACME challenge endpoints
	h.mux.HandleFunc("/challenge/", h.handlers.HandleChallenge)
	// ACME certificate download endpoint
	h.mux.HandleFunc("/cert/", h.handlers.HandleCertificate)
	// ACME authorization endpoints
	h.mux.HandleFunc("/authz/", h.handlers.HandleAuthz)
	// HTTP-01 challenge validation endpoint
	h.mux.HandleFunc("/.well-known/acme-challenge/", h.handlers.HandleHTTP01Challenge)

	return h
}

// ServeHTTP implements the http.Handler interface
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Set content type
	w.Header().Set("Content-Type", "application/json")

	// Handle CORS
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Replay-Nonce, Authorization")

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
		h.handlers.HandleError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Get base URL
	baseURL := h.handlers.GetBaseURL(r)

	// Get directory
	directory := h.handlers.Service.Directory(baseURL)

	// Return directory
	h.handlers.RespondWithJSON(w, http.StatusOK, directory)
}
