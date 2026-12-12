package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxBodySize = 1 << 20 // 1 MB

type HTTPHandler struct {
	mu             sync.Mutex
	sessions       map[string]*session
	pending        int
	maxSessions    int
	idleTimeout    time.Duration
	now            func() time.Time
	allowedOrigins []string
}

func NewHTTPHandler(allowedOrigins []string, maxSessions int) *HTTPHandler {
	if maxSessions <= 0 {
		maxSessions = 1000
	}
	return &HTTPHandler{
		sessions:       make(map[string]*session),
		idleTimeout:    30 * time.Minute,
		now:            time.Now,
		allowedOrigins: allowedOrigins,
		maxSessions:    maxSessions,
	}
}

func (h *HTTPHandler) setCORS(w http.ResponseWriter, r *http.Request) bool {
	if len(h.allowedOrigins) == 0 {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else {
		w.Header().Add("Vary", "Origin")
		origins := r.Header.Values("Origin")
		if len(origins) == 0 {
			return true
		}
		if len(origins) != 1 || !slices.Contains(h.allowedOrigins, origins[0]) {
			return false
		}
		w.Header().Set("Access-Control-Allow-Origin", origins[0])
	}
	w.Header().Set("Access-Control-Allow-Headers",
		"Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, "+
			"X-Umami-Host, X-Umami-Username, X-Umami-Password, X-Umami-Api-Key, X-Umami-Team-Id")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
	return true
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.setCORS(w, r) {
		http.Error(w, "Origin not allowed", http.StatusForbidden)
		return
	}

	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		h.handlePost(w, r)
	case http.MethodGet:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	case http.MethodDelete:
		h.handleDelete(w, r)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (h *HTTPHandler) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodySize+1))
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodySize {
		http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	msg, rpcErr := parseMessage(body)
	if rpcErr != nil {
		writeJSONRPCError(w, nil, rpcErr)
		return
	}

	if !msg.batch && len(msg.calls) == 1 && msg.calls[0].request.Method == initializeMethod {
		h.handleInitialize(w, r, msg.calls[0].request)
		return
	}

	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		if len(msg.calls) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.Error(w, "Missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}

	sess := h.acquireSession(sessionID)
	if sess == nil {
		http.Error(w, "Invalid session", http.StatusNotFound)
		return
	}
	defer h.releaseSession(sess)

	if len(msg.calls) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	replies := msg.dispatch(sess.server)
	for _, resp := range replies {
		if resp.Error != nil && errors.Is(resp.Error.cause, errTokenRejected) {
			h.deleteSession(sessionID)
			http.Error(w, "Invalid session", http.StatusNotFound)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(msg.payload(replies))
}

type umamiCreds struct {
	host     string
	username string
	password string
	apiKey   string
}

func (c umamiCreds) valid() bool {
	if c.host == "" {
		return false
	}
	if c.apiKey != "" {
		return true
	}
	return c.username != "" && c.password != ""
}

func extractUmamiCreds(r *http.Request) umamiCreds {
	creds := umamiCreds{
		host:     r.Header.Get("X-Umami-Host"),
		username: r.Header.Get("X-Umami-Username"),
		password: r.Header.Get("X-Umami-Password"),
		apiKey:   r.Header.Get("X-Umami-Api-Key"),
	}
	if creds.valid() {
		return creds
	}

	query := r.URL.Query()
	qHost := query.Get("umamiHost")
	qUser := query.Get("umamiUsername")
	qPass := query.Get("umamiPassword")
	qKey := query.Get("umamiApiKey")
	if qHost != "" || qUser != "" || qPass != "" || qKey != "" {
		log.Printf("DEPRECATED: credentials in query params — use X-Umami-* headers instead")
	}
	if creds.host == "" {
		creds.host = qHost
	}
	if creds.username == "" {
		creds.username = qUser
	}
	if creds.password == "" {
		creds.password = qPass
	}
	if creds.apiKey == "" {
		creds.apiKey = qKey
	}
	return creds
}

const missingCredsMsg = "Missing required credentials: provide X-Umami-Host plus either " +
	"X-Umami-Api-Key or X-Umami-Username and X-Umami-Password (self-hosted)"

func (h *HTTPHandler) handleInitialize(w http.ResponseWriter, r *http.Request, req Request) {
	creds := extractUmamiCreds(r)

	if !creds.valid() {
		writeJSONRPCError(w, req.ID, &Error{
			Code:    -32602,
			Message: missingCredsMsg,
		})
		return
	}

	var client *UmamiClient
	if creds.apiKey != "" {
		client = NewUmamiClientWithAPIKey(creds.host, creds.apiKey)
	} else {
		client = NewUmamiClient(creds.host, creds.username, creds.password)
	}
	if teamID := r.Header.Get("X-Umami-Team-Id"); teamID != "" {
		client.teamID = teamID
	}
	sessionID, sess, err := h.openSession(r.Context(), client)
	if err != nil {
		writeJSONRPCError(w, req.ID, &Error{
			Code:    -32603,
			Message: err.Error(),
		})
		return
	}

	defer h.releaseSession(sess)

	resp := sess.server.HandleRequest(req)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Mcp-Session-Id", sessionID)
	data, _ := json.Marshal(resp)
	if _, err := w.Write(data); err != nil || r.Context().Err() != nil {
		h.deleteSession(sessionID)
	}
}

func (h *HTTPHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		http.Error(w, "Missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}

	if !h.deleteSession(sessionID) {
		http.Error(w, "Invalid session", http.StatusNotFound)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func generateSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (h *HTTPHandler) handleServerCard(w http.ResponseWriter, _ *http.Request) {
	toolsData, _ := toolsFS.ReadFile("tools.json")
	promptsData, _ := promptsFS.ReadFile("prompts.json")

	var tools []json.RawMessage
	_ = json.Unmarshal(toolsData, &tools)

	var prompts []json.RawMessage
	_ = json.Unmarshal(promptsData, &prompts)

	card := map[string]any{
		"serverInfo": map[string]string{
			"name":    "umami-mcp",
			"version": version,
		},
		"tools":   tools,
		"prompts": prompts,
		"resources": []map[string]any{
			{
				"uri":         "umami://websites",
				"name":        "Website List",
				"description": "List of all websites configured in Umami",
				"mimeType":    "application/json",
			},
		},
	}

	w.Header().Set("Content-Type", "application/json")
	data, _ := json.Marshal(card)
	_, _ = w.Write(data)
}

func writeJSONRPCError(w http.ResponseWriter, id any, rpcErr *Error) {
	resp := Response{JSONRPC: "2.0", ID: id, Error: rpcErr}
	w.Header().Set("Content-Type", "application/json")
	data, _ := json.Marshal(resp)
	_, _ = w.Write(data)
}

func parseOrigins(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	return origins
}
