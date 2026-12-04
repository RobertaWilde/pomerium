package recoverycode

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DefaultHTTPPathPrefix is the mount prefix for the recovery-code API. In
// Pomerium it is mounted behind the authenticated dashboard subrouter (and
// CSRF protection), alongside the existing WebAuthn endpoints.
const DefaultHTTPPathPrefix = "/recovery-codes"

// HTTPUserIDFunc resolves the authenticated user ID from an HTTP request.
// Pomerium wiring supplies the user from the verified session (the same
// Session.UserId used by internal/handlers/webauthn); the default falls back
// to the user_id field in the request body/query for standalone use.
type HTTPUserIDFunc func(r *http.Request) (string, error)

// HTTPHandler exposes the recovery-code manager over JSON/HTTP. It is
// transport-only: authentication, CSRF and authorization are enforced by the
// surrounding Pomerium router/middleware.
type HTTPHandler struct {
	Manager    *Manager
	Prefix     string
	UserIDFunc HTTPUserIDFunc
}

// HTTPOption configures an HTTPHandler.
type HTTPOption func(*HTTPHandler)

// WithHTTPPrefix overrides the URL prefix.
func WithHTTPPrefix(prefix string) HTTPOption {
	return func(h *HTTPHandler) {
		if prefix != "" {
			h.Prefix = strings.TrimRight(prefix, "/")
		}
	}
}

// WithHTTPUserIDFunc sets the authenticated-user resolver.
func WithHTTPUserIDFunc(fn HTTPUserIDFunc) HTTPOption {
	return func(h *HTTPHandler) {
		if fn != nil {
			h.UserIDFunc = fn
		}
	}
}

// NewHTTPHandler builds an http.Handler for the manager.
func NewHTTPHandler(manager *Manager, opts ...HTTPOption) http.Handler {
	h := &HTTPHandler{Manager: manager, Prefix: DefaultHTTPPathPrefix}
	for _, opt := range opts {
		opt(h)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+h.Prefix+"/batches", h.handleIssueBatch)
	mux.HandleFunc("POST "+h.Prefix+"/redeem", h.handleRedeem)
	mux.HandleFunc("GET "+h.Prefix+"/status", h.handleStatus)
	return mux
}

type issueBatchRequest struct {
	UserID string `json:"user_id"`
	// Size is optional; the manager default applies when zero.
	Size int `json:"size"`
}

type issueBatchResponse struct {
	Batch *Batch   `json:"batch"`
	Codes []string `json:"codes"`
}

type redeemRequest struct {
	UserID string `json:"user_id"`
	Code   string `json:"code"`
}

type statusResponse struct {
	Stats *UserStats `json:"stats"`
}

func (h *HTTPHandler) handleIssueBatch(w http.ResponseWriter, r *http.Request) {
	var req issueBatchRequest
	if err := decodeJSON(r, &req); err != nil {
		writeHTTPError(w, http.StatusBadRequest, err)
		return
	}
	userID, err := h.resolveUserID(r, req.UserID)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	// The manager's configured batch size is the source of truth; a request
	// size is accepted only when it matches the manager configuration.
	if req.Size != 0 && req.Size != h.Manager.batchSize {
		writeHTTPError(w, http.StatusBadRequest, fmt.Errorf("%w: requested size %d does not match manager batch size %d", ErrInvalidArgument, req.Size, h.Manager.batchSize))
		return
	}
	batch, codes, err := h.Manager.IssueBatch(r.Context(), userID)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, issueBatchResponse{Batch: batch, Codes: codes})
}

func (h *HTTPHandler) handleRedeem(w http.ResponseWriter, r *http.Request) {
	var req redeemRequest
	if err := decodeJSON(r, &req); err != nil {
		writeHTTPError(w, http.StatusBadRequest, err)
		return
	}
	userID, err := h.resolveUserID(r, req.UserID)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	result, err := h.Manager.Redeem(r.Context(), userID, req.Code)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	// Idempotent replays are still a successful processed redemption; the
	// outcome field lets the MFA layer decide whether to establish a session.
	writeJSON(w, http.StatusOK, result)
}

func (h *HTTPHandler) handleStatus(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	resolved, err := h.resolveUserID(r, userID)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	stats, err := h.Manager.Stats(r.Context(), resolved)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusResponse{Stats: stats})
}

func (h *HTTPHandler) resolveUserID(r *http.Request, fallback string) (string, error) {
	if h.UserIDFunc != nil {
		return h.UserIDFunc(r)
	}
	userID := strings.TrimSpace(fallback)
	if userID == "" {
		return "", fmt.Errorf("%w: user_id is required", ErrInvalidArgument)
	}
	return userID, nil
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type httpError struct {
	Error string `json:"error"`
}

func writeHTTPError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, httpError{Error: err.Error()})
}

// writeManagerError maps domain sentinels to HTTP status codes.
func writeManagerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidArgument):
		writeHTTPError(w, http.StatusBadRequest, err)
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrCodeAlreadyUsed):
		writeHTTPError(w, http.StatusUnauthorized, err)
	case errors.Is(err, ErrBatchExpired):
		writeHTTPError(w, http.StatusGone, err)
	case errors.Is(err, ErrNoActiveBatch), errors.Is(err, ErrCodesExhausted):
		writeHTTPError(w, http.StatusConflict, err)
	default:
		writeHTTPError(w, http.StatusInternalServerError, err)
	}
}
