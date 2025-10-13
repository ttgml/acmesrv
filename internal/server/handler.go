package server

import (
	"net/http"
	"strings"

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
	// Set Access-Control-Expose-Headers header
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
