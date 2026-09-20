package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"acmesrv/internal/acme"
)

// 时间配置常量
const (
	DefaultOrderExpiration = 7 * 24 * time.Hour // 订单默认过期时间：7天
	DefaultAuthzExpiration = 24 * time.Hour     // 授权默认过期时间：24小时
)

// HandleNewOrder handles the ACME new order endpoint
func (h *HandlerGroup) HandleNewOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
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

	// Extract account ID from JWS
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Get payload with safe type checking
	payloadVal, ok := jws["payload"]
	if !ok || payloadVal == nil {
		h.HandleError(w, r, http.StatusBadRequest, "Missing payload")
		return
	}
	payload, ok := payloadVal.(map[string]interface{})
	if !ok {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid payload format")
		return
	}

	// Extract identifiers from payload
	identifiers := []acme.Identifier{}
	if identifiersVal, ok := payload["identifiers"]; ok && identifiersVal != nil {
		identifiersList, ok := identifiersVal.([]interface{})
		if ok {
			for _, id := range identifiersList {
				idMap, ok := id.(map[string]interface{})
				if ok {
					typ, typOk := idMap["type"].(string)
					value, valueOk := idMap["value"].(string)
					if typOk && valueOk {
						identifiers = append(identifiers, acme.Identifier{
							Type:  typ,
							Value: value,
						})
					}
				}
			}
		}
	}

	if len(identifiers) == 0 {
		h.HandleError(w, r, http.StatusBadRequest, "Missing or invalid identifiers")
		return
	}

	// Optional order validity window (RFC 8555 Section 7.4)
	notBefore, _ := payload["notBefore"].(string)
	notAfter, _ := payload["notAfter"].(string)

	// Create new order
	order, err := h.Service.NewOrder(accountID, identifiers, notBefore, notAfter)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Set Location header
	baseURL := h.GetBaseURL(r)
	w.Header().Set("Location", fmt.Sprintf("%s/order/%s", baseURL, order.ID))

	// Build authorization URLs - 为每个标识符创建一个授权URL
	authorizationURLs := make([]string, 0)
	for _, identifier := range identifiers {
		// Create authorization for this identifier
		authzID := generateRandomString(16)
		authz := &acme.Authorization{
			ID:         authzID,
			OrderID:    order.ID,
			Identifier: identifier,
			Status:     "pending",
			Expires:    time.Now().Add(DefaultAuthzExpiration).Format(time.RFC3339),
			Wildcard:   strings.HasPrefix(identifier.Value, "*."),
		}

		// Save authorization to database
		if err := h.Service.SaveAuthorization(authz); err != nil {
			h.HandleError(w, r, http.StatusInternalServerError, "Failed to save authorization")
			return
		}

		authorizationURLs = append(authorizationURLs, fmt.Sprintf("%s/authz/%s", baseURL, authzID))
	}

	// Prepare order response
	orderResponse := map[string]interface{}{
		"id":             order.ID,
		"status":         order.Status,
		"expires":        time.Now().Add(DefaultOrderExpiration).Format(time.RFC3339), // 使用配置的默认过期时间
		"identifiers":    identifiers,
		"authorizations": authorizationURLs,
		"finalize":       fmt.Sprintf("%s/order/%s/finalize", baseURL, order.ID),
		"account":        fmt.Sprintf("%s/account/%s", baseURL, accountID),
	}

	// Only add notBefore and notAfter if they are not empty
	if order.NotBefore != "" {
		orderResponse["notBefore"] = order.NotBefore
	}
	if order.NotAfter != "" {
		orderResponse["notAfter"] = order.NotAfter
	}

	// Return order details
	h.RespondWithJSON(w, r, http.StatusCreated, orderResponse)
}

// HandleOrder handles the ACME order endpoint
func (h *HandlerGroup) HandleOrder(w http.ResponseWriter, r *http.Request) {
	// ACME客户端使用POST-as-GET方法获取订单详情
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract order ID from URL
	orderID := strings.TrimPrefix(r.URL.Path, "/order/")
	if orderID == "" || strings.Contains(orderID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid order ID")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Extract account ID from JWS
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Get order - 使用helper中的方法而不是Service接口中的
	order, err := h.GetOrderByID(orderID)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}

	// Verify account ownership
	if order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Prepare order response using actual order data
	baseURL := h.GetBaseURL(r)

	log.Printf("[DEBUG-ORDER] Getting authorizations for order: %s", order.ID)
	// Get authorizations from database for this order
	authzList, err := h.Service.GetAuthorizationsByOrderID(order.ID)
	log.Printf("[DEBUG-ORDER] Got authorizations: %d, err: %v", len(authzList), err)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to get authorizations")
		return
	}

	// Build authorization URLs from database
	authzURLs := make([]string, 0)
	for _, authz := range authzList {
		authzURLs = append(authzURLs, fmt.Sprintf("%s/authz/%s", baseURL, authz.ID))
	}

	orderResponse := map[string]interface{}{
		"id":             order.ID,
		"status":         order.Status,
		"expires":        order.Expires.Format(time.RFC3339),
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       fmt.Sprintf("%s/order/%s/finalize", baseURL, order.ID),
		"account":        fmt.Sprintf("%s/account/%s", baseURL, order.AccountID),
	}

	// Add certificate URL if order is valid
	if order.Status == "valid" && order.CertURL != "" {
		orderResponse["certificate"] = fmt.Sprintf("%s/cert/%s", baseURL, order.CertURL)
	}

	// Add notBefore and notAfter if available (only if not empty)
	if order.NotBefore != "" {
		orderResponse["notBefore"] = order.NotBefore
	}
	if order.NotAfter != "" {
		orderResponse["notAfter"] = order.NotAfter
	}

	// Return order details
	h.RespondWithJSON(w, r, http.StatusOK, orderResponse)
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

// HandleGetOrder handles GET requests for order details
func (h *HandlerGroup) HandleGetOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract order ID from URL
	orderID := strings.TrimPrefix(r.URL.Path, "/order/")
	if orderID == "" || strings.Contains(orderID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid order ID")
		return
	}

	// Get order - 使用helper中的方法而不是Service接口中的
	order, getOrderErr := h.GetOrderByID(orderID)
	if getOrderErr != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}

	// Prepare order response using actual order data
	baseURL := h.GetBaseURL(r)

	log.Printf("[DEBUG-ORDER-POST] Getting authorizations for order: %s", order.ID)
	// Get authorizations from database for this order
	authzList, err := h.Service.GetAuthorizationsByOrderID(order.ID)
	log.Printf("[DEBUG-ORDER-POST] Got authorizations: %d, err: %v", len(authzList), err)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to get authorizations")
		return
	}

	// Build authorization URLs from database
	authzURLs := make([]string, 0)
	for _, authz := range authzList {
		authzURLs = append(authzURLs, fmt.Sprintf("%s/authz/%s", baseURL, authz.ID))
	}

	orderResponse := map[string]interface{}{
		"id":             order.ID,
		"status":         order.Status,
		"expires":        order.Expires.Format(time.RFC3339),
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       fmt.Sprintf("%s/order/%s/finalize", baseURL, order.ID),
		"account":        fmt.Sprintf("%s/account/%s", baseURL, order.AccountID),
	}

	// Add certificate URL if order is valid
	if order.Status == "valid" && order.CertURL != "" {
		orderResponse["certificate"] = fmt.Sprintf("%s/cert/%s", baseURL, order.CertURL)
	}

	// Add notBefore and notAfter if available
	if order.NotBefore != "" {
		orderResponse["notBefore"] = order.NotBefore
	}
	if order.NotAfter != "" {
		orderResponse["notAfter"] = order.NotAfter
	}

	// Return order details
	h.RespondWithJSON(w, r, http.StatusOK, orderResponse)
}

// HandleFinalizeOrder handles the ACME order finalize endpoint
func (h *HandlerGroup) HandleFinalizeOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Extract order ID from URL
	orderID := strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/finalize"), "/order/")
	if orderID == "" || strings.Contains(orderID, "/") {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid order ID")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Extract account ID from JWS
	accountID, err := h.GetAccountIDFromJWS(jws)
	if err != nil {
		h.HandleError(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// Get order - 使用helper中的方法而不是Service接口中的
	order, getOrderErr := h.GetOrderByID(orderID)
	if getOrderErr != nil {
		h.HandleError(w, r, http.StatusNotFound, "Order not found")
		return
	}

	// 验证账户所有权
	if order.AccountID != accountID {
		h.HandleError(w, r, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Get payload with safe type checking
	payloadVal, ok := jws["payload"]
	if !ok || payloadVal == nil {
		h.HandleError(w, r, http.StatusBadRequest, "Missing payload")
		return
	}
	payload, ok := payloadVal.(map[string]interface{})
	if !ok {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid payload format")
		return
	}

	// Extract CSR
	csrVal, ok := payload["csr"]
	if !ok || csrVal == nil {
		h.HandleError(w, r, http.StatusBadRequest, "Missing CSR")
		return
	}
	csrStr, ok := csrVal.(string)
	if !ok {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid CSR format")
		return
	}

	// Decode CSR (base64 URL encoded)
	csrData, err := base64.RawURLEncoding.DecodeString(csrStr)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, "Invalid CSR encoding")
		return
	}

	// Finalize order - Service.FinalizeOrder返回证书ID字符串
	certificateID, err := h.Service.FinalizeOrder(orderID, csrData)
	if err != nil {
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Get the actual order data after finalization
	finalizedOrder, err := h.GetOrderByID(orderID)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to get finalized order")
		return
	}

	// Prepare order response using actual order data
	baseURL := h.GetBaseURL(r)

	// Get authorizations from database for this order
	authzList, err := h.Service.GetAuthorizationsByOrderID(finalizedOrder.ID)
	if err != nil {
		h.HandleError(w, r, http.StatusInternalServerError, "Failed to get authorizations")
		return
	}

	// Build authorization URLs from database
	authzURLs := make([]string, 0)
	for _, authz := range authzList {
		authzURLs = append(authzURLs, fmt.Sprintf("%s/authz/%s", baseURL, authz.ID))
	}

	orderResponse := map[string]interface{}{
		"id":             finalizedOrder.ID,
		"status":         finalizedOrder.Status,
		"expires":        finalizedOrder.Expires.Format(time.RFC3339),
		"identifiers":    finalizedOrder.Identifiers,
		"authorizations": authzURLs,
		"finalize":       fmt.Sprintf("%s/order/%s/finalize", baseURL, finalizedOrder.ID),
		"account":        fmt.Sprintf("%s/account/%s", baseURL, finalizedOrder.AccountID),
		"certificate":    fmt.Sprintf("%s/cert/%s", baseURL, certificateID),
	}

	// Add notBefore and notAfter if available
	if finalizedOrder.NotBefore != "" {
		orderResponse["notBefore"] = finalizedOrder.NotBefore
	}
	if finalizedOrder.NotAfter != "" {
		orderResponse["notAfter"] = finalizedOrder.NotAfter
	}

	// Return order details
	h.RespondWithJSON(w, r, http.StatusOK, orderResponse)
}
