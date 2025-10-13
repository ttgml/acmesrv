package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"acmesrv/internal/acme"
)

// HandleAccount handles the ACME account endpoint for updates
func (h *HandlerGroup) HandleAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.HandleError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Parse JWS request
	jws, err := h.ParseJWSRequest(r)
	if err != nil {
		log.Printf("[ERROR] Failed to parse JWS request: %v", err)
		h.HandleError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// Debug logging for account update request
	log.Printf("[INFO] Account update request received from %s", r.RemoteAddr)
	if h.Debug {
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Request headers: %v", r.Header)
		// Log JWS payload in a pretty format
		if payload, ok := jws["payload"]; ok {
			payloadJSON, _ := json.MarshalIndent(payload, "", "  ")
			log.Printf("[DEBUG] JWS payload: %s", string(payloadJSON))
		}
	}

	// Initialize jwk variable
	var jwk map[string]interface{}

	// Get payload with safe type checking
	payloadVal, ok := jws["payload"]
	if !ok || payloadVal == nil {
		// For unregister requests, payload might be empty or null
		// Create a default payload with deactivated status
		payload := map[string]interface{}{
			"status": "deactivated",
		}
		// Proceed with processing the default payload
		h.processAccountUpdate(w, r, jwk, "", payload)
		return
	}

	// Try to convert payload to map[string]interface{}
	payload, ok := payloadVal.(map[string]interface{})
	if !ok {
		// If payload is not a map, create a simple payload for deactivation
		// This handles cases where Certbot sends a different payload format for unregister
		log.Printf("[INFO] Payload is not a map, creating default deactivation payload")
		payload = map[string]interface{}{
			"status": "deactivated",
		}
	}

	// Extract JWK for account identification

	// First try to get JWK from payload
	jwkVal, ok := payload["jwk"]
	if ok && jwkVal != nil {
		jwkMap, ok := jwkVal.(map[string]interface{})
		if ok {
			jwk = jwkMap
		}
	}

	// If JWK not found in payload, try to get it from protected header
	if jwk == nil {
		protectedVal, ok := jws["protected"]
		if ok && protectedVal != nil {
			protectedStr, ok := protectedVal.(string)
			if ok {
				// Decode protected header (base64 URL encoded)
				protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr)
				if err == nil {
					var protectedJSON map[string]interface{}
					if err := json.Unmarshal(protectedData, &protectedJSON); err == nil {
						if jwkVal, ok := protectedJSON["jwk"]; ok && jwkVal != nil {
							if jwkMap, ok := jwkVal.(map[string]interface{}); ok {
								jwk = jwkMap
							}
						}
					}
				}
			}
		}
	}

	// If still no JWK found, try to use the account ID from URL
	accountID := strings.TrimPrefix(r.URL.Path, "/account/")

	// Process the account update
	h.processAccountUpdate(w, r, jwk, accountID, payload)
}

// processAccountUpdate handles the actual account update logic
func (h *HandlerGroup) processAccountUpdate(w http.ResponseWriter, r *http.Request, jwk map[string]interface{}, accountID string, payload map[string]interface{}) {
	var account *acme.Account
	var exists bool

	if jwk != nil {
		// Find account by JWK
		account, exists = h.Service.GetAccountByJWK(jwk)
	} else if accountID != "" {
		// Use account ID from URL
		var err error
		account, err = h.Service.GetAccountByID(accountID)
		if err != nil {
			exists = false
		} else {
			exists = true
		}
	}

	// Check if this is a deactivation request and the account doesn't exist
	// According to user request, we should ignore account not found errors for unregister
	statusUpdate, statusUpdateExists := payload["status"].(string)
	if !exists && statusUpdateExists && statusUpdate == "deactivated" {
		// Account doesn't exist but user is trying to deactivate it
		// Return a successful response with 200 OK instead of 404
		log.Printf("[INFO] Ignoring deactivation of non-existent account")

		// Generate new nonce
		nonce := h.Service.NewNonce()
		// Set Replay-Nonce header
		w.Header().Set("Replay-Nonce", nonce)

		// Set Location header if we have an account ID
		baseURL := h.GetBaseURL(r)
		if accountID != "" {
			w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, accountID))
		} else if jwk != nil {
			// Generate an account ID from JWK for Location header
			if id, err := h.Service.GenerateAccountID(jwk); err == nil {
				w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, id))
			}
		}

		// Return a success response with deactivated status
		h.RespondWithJSON(w, r, http.StatusOK, map[string]interface{}{
			"status": "deactivated",
		})
		return
	}

	// For other operations, we still need a valid account
	if !exists {
		h.HandleError(w, r, http.StatusNotFound, "account not found")
		return
	}
	accountID = account.ID

	// Update account
	updatedAccount, err := h.Service.UpdateAccount(accountID, payload)
	if err != nil {
		h.HandleError(w, r, http.StatusNotFound, err.Error())
		return
	}
	account = updatedAccount

	// Generate new nonce
	nonce := h.Service.NewNonce()
	// Set Replay-Nonce header
	w.Header().Set("Replay-Nonce", nonce)

	// No need to set Location header here since it's already handled in previous code paths

	// Convert account to a map for proper JSON serialization
	accountMap := map[string]interface{}{
		"id":         account.ID,
		"contact":    account.Contact,
		"status":     account.Status,
		"created_at": account.CreatedAt,
	}

	// Convert Key from []byte back to JSON object
	if len(account.Key) > 0 {
		var jwk map[string]interface{}
		if err := json.Unmarshal(account.Key, &jwk); err == nil {
			accountMap["key"] = jwk
		}
	}

	// Return updated account details
	h.RespondWithJSON(w, r, http.StatusOK, accountMap)
}

// HandleNewAccount handles the ACME new account endpoint
func (h *HandlerGroup) HandleNewAccount(w http.ResponseWriter, r *http.Request) {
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

	// Debug logging for new-account request
	log.Printf("[INFO] New account request received from %s", r.RemoteAddr)
	if h.Debug {
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request URL: %s", r.URL.String())
		log.Printf("[DEBUG] Request method: %s", r.Method)
		log.Printf("[DEBUG] Request headers: %v", r.Header)
		// Log entire JWS for debugging
		jwsJSON, _ := json.MarshalIndent(jws, "", "  ")
		log.Printf("[DEBUG] Full JWS: %s", string(jwsJSON))
		// Log JWS payload in a pretty format
		if payload, ok := jws["payload"]; ok {
			payloadJSON, _ := json.MarshalIndent(payload, "", "  ")
			log.Printf("[DEBUG] JWS payload: %s", string(payloadJSON))
		}
		// Log protected header if available
		if protected, ok := jws["protected"]; ok {
			log.Printf("[DEBUG] Protected header (raw): %v", protected)
			if protectedStr, ok := protected.(string); ok {
				if protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr); err == nil {
					var protectedJSON map[string]interface{}
					if err := json.Unmarshal(protectedData, &protectedJSON); err == nil {
						protectedJSONStr, _ := json.MarshalIndent(protectedJSON, "", "  ")
						log.Printf("[DEBUG] Protected header (decoded): %s", string(protectedJSONStr))
						// Check if JWK is in the decoded protected header
						if jwkVal, ok := protectedJSON["jwk"]; ok && jwkVal != nil {
							log.Printf("[DEBUG] JWK found in decoded protected header: %v", jwkVal)
						} else {
							log.Printf("[DEBUG] No JWK found in decoded protected header")
						}
					} else {
						log.Printf("[DEBUG] Failed to unmarshal protected header: %v", err)
					}
				} else {
					log.Printf("[DEBUG] Failed to decode protected header: %v", err)
				}
			}
		}

		// Get payload with safe type checking
		payloadVal, ok := jws["payload"]
		var payload map[string]interface{}

		if !ok || payloadVal == nil {
			// For some ACME clients, payload might be empty or null
			// Create a default empty payload
			log.Printf("[INFO] Payload is missing or null, creating default empty payload")
			payload = map[string]interface{}{}
		} else {
			// Try to convert payload to map[string]interface{}
			var ok bool
			payload, ok = payloadVal.(map[string]interface{})
			if !ok {
				// If payload is not a map, create a default empty payload
				// This handles cases where Certbot sends a different payload format
				log.Printf("[INFO] Payload is not a map, creating default empty payload")
				payload = map[string]interface{}{}
			}
		}

		// Extract JWK, contact, and termsAgreed
		// In ACME protocol, JWK can be in the payload or in the protected header
		var jwk map[string]interface{}

		// First try to get JWK from payload
		jwkVal, ok := payload["jwk"]
		if ok && jwkVal != nil {
			jwkMap, ok := jwkVal.(map[string]interface{})
			if ok {
				jwk = jwkMap
				if h.Debug {
					log.Printf("[DEBUG] JWK found in payload: %v", jwk)
				}
			}
		}

		// If JWK not found in payload, try to get it from protected header
		if jwk == nil {
			protectedVal, ok := jws["protected"]
			if ok && protectedVal != nil {
				if h.Debug {
					log.Printf("[DEBUG] Trying to extract JWK from protected header")
				}

				// ParseJWSRequest already decoded the protected header, so it's a map[string]interface{}
				if protectedJSON, ok := protectedVal.(map[string]interface{}); ok {
					if h.Debug {
						protectedJSONStr, _ := json.MarshalIndent(protectedJSON, "", "  ")
						log.Printf("[DEBUG] Protected header (already decoded): %s", string(protectedJSONStr))
					}
					if jwkVal, ok := protectedJSON["jwk"]; ok && jwkVal != nil {
						if jwkMap, ok := jwkVal.(map[string]interface{}); ok {
							jwk = jwkMap
							if h.Debug {
								log.Printf("[DEBUG] JWK found in protected header: %v", jwk)
							}
						}
					} else {
						if h.Debug {
							log.Printf("[DEBUG] No JWK found in protected header")
						}
					}
				} else if protectedStr, ok := protectedVal.(string); ok {
					// Fallback: if for some reason it's still a string, decode it
					if h.Debug {
						log.Printf("[DEBUG] Protected header is still a string, decoding...")
					}
					protectedData, err := base64.RawURLEncoding.DecodeString(protectedStr)
					if err == nil {
						var protectedJSON map[string]interface{}
						if err := json.Unmarshal(protectedData, &protectedJSON); err == nil {
							if h.Debug {
								protectedJSONStr, _ := json.MarshalIndent(protectedJSON, "", "  ")
								log.Printf("[DEBUG] Protected header decoded: %s", string(protectedJSONStr))
							}
							if jwkVal, ok := protectedJSON["jwk"]; ok && jwkVal != nil {
								if jwkMap, ok := jwkVal.(map[string]interface{}); ok {
									jwk = jwkMap
									if h.Debug {
										log.Printf("[DEBUG] JWK found in protected header: %v", jwk)
									}
								}
							} else {
								if h.Debug {
									log.Printf("[DEBUG] No JWK found in protected header")
								}
							}
						} else {
							if h.Debug {
								log.Printf("[DEBUG] Failed to unmarshal protected header: %v", err)
							}
						}
					} else {
						if h.Debug {
							log.Printf("[DEBUG] Failed to decode protected header: %v", err)
						}
					}
				}
			} else {
				if h.Debug {
					log.Printf("[DEBUG] No protected header found in JWS")
				}
			}
		}

		// If still no JWK found, return error
		if jwk == nil {
			log.Printf("[ERROR] No JWK found in new-account request")
			h.HandleError(w, r, http.StatusBadRequest, "Missing or invalid JWK")
			return
		}

		if h.Debug {
			log.Printf("[DEBUG] JWK validation successful: %v", jwk)
		}
		contact := []string{}
		if contactVal, ok := payload["contact"]; ok && contactVal != nil {
			log.Printf("[INFO] Raw contact value: %v, type: %T", contactVal, contactVal)
			contactList, ok := contactVal.([]interface{})
			if ok {
				for _, c := range contactList {
					if cStr, ok := c.(string); ok {
						contact = append(contact, cStr)
					}
				}
			} else {
				// ACME协议要求contact必须是字符串数组，拒绝其他类型
				h.HandleError(w, r, http.StatusBadRequest, "contact field must be an array of strings")
				return
			}
		} else {
			log.Printf("[INFO] No contact information found in payload")
		}

		termsAgreed := false
		if termsVal, ok := payload["termsOfServiceAgreed"]; ok && termsVal != nil {
			if boolVal, ok := termsVal.(bool); ok {
				termsAgreed = boolVal
			}
		} else {
			// ACME协议要求必须提供termsOfServiceAgreed字段
			log.Printf("[ERROR] termsOfServiceAgreed field is missing in new-account request")
			h.HandleError(w, r, http.StatusBadRequest, "termsOfServiceAgreed field is required")
			return
		}

		// Check if this is a request to only return existing account
		onlyReturnExisting := false
		if onlyReturnVal, ok := payload["onlyReturnExisting"]; ok && onlyReturnVal != nil {
			if boolVal, ok := onlyReturnVal.(bool); ok {
				onlyReturnExisting = boolVal
			}
		}

		// Handle onlyReturnExisting requests
		if onlyReturnExisting {
			// Generate new nonce
			nonce := h.Service.NewNonce()
			// Set Replay-Nonce header
			w.Header().Set("Replay-Nonce", nonce)

			// Set base URL for Location header
			baseURL := h.GetBaseURL(r)

			// Try to get existing account by JWK
			existingAccount, exists := h.Service.GetAccountByJWK(jwk)
			if exists {
				// Set Location header with existing account ID
				w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, existingAccount.ID))

				// Convert account to a map for proper JSON serialization
				accountMap := map[string]interface{}{
					"id":         existingAccount.ID,
					"contact":    existingAccount.Contact,
					"status":     existingAccount.Status,
					"created_at": existingAccount.CreatedAt,
				}

				// Convert Key from []byte back to JSON object
				if len(existingAccount.Key) > 0 {
					var jwkObj map[string]interface{}
					if err := json.Unmarshal(existingAccount.Key, &jwkObj); err == nil {
						accountMap["key"] = jwkObj
					}
				}

				// Return existing account details
				h.RespondWithJSON(w, r, http.StatusOK, accountMap)
			} else {
				// Even if account doesn't exist, we need to set Location header
				// as Certbot client expects it
				// Generate account ID based on JWK for Location header
				accountID, err := h.Service.GenerateAccountID(jwk)
				if err != nil {
					// If we can't generate account ID, just use a placeholder
					accountID = "placeholder-account-id"
				}
				w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, accountID))

				// If account doesn't exist, still return success for unregister operation
				// According to user's requirement, return successful response even if account doesn't exist
				w.WriteHeader(http.StatusOK)
				// Return empty response body
				w.Write([]byte("{}"))
			}
			return
		}

		// Special handling for Certbot unregister requests
		// We need to check if this is an unregister request by checking if onlyReturnExisting is true
		if !onlyReturnExisting {
			// If this is not an onlyReturnExisting request, create a new account
			log.Printf("[INFO] Creating new account with contact: %v, termsAgreed: %v", contact, termsAgreed)
			account, err := h.Service.NewAccount(jwk, contact, termsAgreed)
			if err != nil {
				log.Printf("[ERROR] Failed to create new account: %v", err)
				// If account already exists, handle it as a registration conflict
				if err.Error() == "account already exists" {
					// 账户已存在时，返回现有账户信息而不是停用账户
					existingAccount, exists := h.Service.GetAccountByJWK(jwk)
					if exists {
						log.Printf("[INFO] Account already exists, returning existing account: %s", existingAccount.ID)

						// Generate new nonce
						nonce := h.Service.NewNonce()
						// Set Replay-Nonce header
						w.Header().Set("Replay-Nonce", nonce)

						// Set Location header
						baseURL := h.GetBaseURL(r)
						w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, existingAccount.ID))

						// Convert account to a map for proper JSON serialization
						accountMap := map[string]interface{}{
							"id":         existingAccount.ID,
							"contact":    existingAccount.Contact,
							"status":     existingAccount.Status,
							"created_at": existingAccount.CreatedAt,
						}

						// Convert Key from []byte back to JSON object
						if len(existingAccount.Key) > 0 {
							var jwkObj map[string]interface{}
							if err := json.Unmarshal(existingAccount.Key, &jwkObj); err == nil {
								accountMap["key"] = jwkObj
							}
						}

						// Return existing account details with 200 status
						h.RespondWithJSON(w, r, http.StatusOK, accountMap)
						return
					}
				}
				h.HandleError(w, r, http.StatusConflict, err.Error())
				return
			}

			// Generate new nonce
			nonce := h.Service.NewNonce()
			// Set Replay-Nonce header
			w.Header().Set("Replay-Nonce", nonce)

			// Set Location header
			baseURL := h.GetBaseURL(r)
			w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, account.ID))

			// Convert account to a map for proper JSON serialization
			// especially for the Key field which needs to be an object, not base64 encoded
			accountMap := map[string]interface{}{
				"id":         account.ID,
				"contact":    account.Contact,
				"status":     account.Status,
				"created_at": account.CreatedAt,
			}

			// Convert Key from []byte back to JSON object
			if len(account.Key) > 0 {
				var jwkObj map[string]interface{}
				if err := json.Unmarshal(account.Key, &jwkObj); err == nil {
					accountMap["key"] = jwkObj
				}
			}

			// Return account details with properly formatted key
			log.Printf("[INFO] New account created successfully: %s", account.ID)
			h.RespondWithJSON(w, r, http.StatusCreated, accountMap)
			return
		} else {
			// For onlyReturnExisting requests, handle potential unregister for non-existent account
			// We don't need to use existingAccount variable since we only care about non-existent accounts
			existingAccount, exists := h.Service.GetAccountByJWK(jwk)
			if !exists {
				log.Printf("[INFO] Handling potential unregister request for non-existent account")

				// Generate new nonce
				nonce := h.Service.NewNonce()
				// Set Replay-Nonce header
				w.Header().Set("Replay-Nonce", nonce)

				// Set Location header with a generated account ID
				baseURL := h.GetBaseURL(r)
				accountID, err := h.Service.GenerateAccountID(jwk)
				if err != nil {
					accountID = "placeholder-account-id"
				}
				w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, accountID))

				// Return successful response with deactivated status
				h.RespondWithJSON(w, r, http.StatusOK, map[string]interface{}{
					"status": "deactivated",
				})
				return
			} else {
				// If account exists and onlyReturnExisting is true, return the existing account
				log.Printf("[INFO] Account exists for onlyReturnExisting request: %s", existingAccount.ID)

				// Generate new nonce
				nonce := h.Service.NewNonce()
				// Set Replay-Nonce header
				w.Header().Set("Replay-Nonce", nonce)

				// Set base URL for Location header
				baseURL := h.GetBaseURL(r)
				w.Header().Set("Location", fmt.Sprintf("%s/account/%s", baseURL, existingAccount.ID))

				// Convert account to a map for proper JSON serialization
				accountMap := map[string]interface{}{
					"id":         existingAccount.ID,
					"contact":    existingAccount.Contact,
					"status":     existingAccount.Status,
					"created_at": existingAccount.CreatedAt,
				}

				// Convert Key from []byte back to JSON object
				if len(existingAccount.Key) > 0 {
					var jwkObj map[string]interface{}
					if err := json.Unmarshal(existingAccount.Key, &jwkObj); err == nil {
						accountMap["key"] = jwkObj
					}
				}

				// Return existing account details
				h.RespondWithJSON(w, r, http.StatusOK, accountMap)
				return
			}
		}

		// The function ends here as all possible code paths already handle their own responses
	}

}
