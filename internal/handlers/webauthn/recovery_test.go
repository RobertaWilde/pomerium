package webauthn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/recoverycode"
)

type recoveryMockBroker struct {
	databroker.DataBrokerServiceClient
	patchCalls int
}

func (m *recoveryMockBroker) Patch(
	_ context.Context,
	_ *databroker.PatchRequest,
	_ ...grpc.CallOption,
) (*databroker.PatchResponse, error) {
	m.patchCalls++
	return &databroker.PatchResponse{
		ServerVersion: 42,
		Records:       []*databroker.Record{{Version: 7}},
	}, nil
}

type recoveryFakeHandleWriter struct {
	written *session.Handle
}

func (w *recoveryFakeHandleWriter) ClearSessionHandle(http.ResponseWriter) {}

func (w *recoveryFakeHandleWriter) WriteSessionHandle(_ http.ResponseWriter, h *session.Handle) error {
	w.written = h
	return nil
}

func (w *recoveryFakeHandleWriter) WriteSessionHandleJWT(http.ResponseWriter, []byte) error {
	return nil
}

type recoveryFakeClock struct{ t time.Time }

func (c *recoveryFakeClock) Now() time.Time { return c.t }

func newRecoveryTestState(t *testing.T, verifier RecoveryCodeVerifier) (*State, *recoveryMockBroker, *recoveryFakeHandleWriter) {
	t.Helper()
	broker := &recoveryMockBroker{}
	writer := &recoveryFakeHandleWriter{}
	sess := session.New("idp-test", "sess-1")
	sess.UserId = "user-1"
	state := &State{
		Client:        broker,
		Session:       sess,
		SessionHandle: &session.Handle{Id: "sess-1", UserId: "user-1"},
		SessionStore:  writer,
		SharedKey:     []byte("0123456789abcdef0123456789abcdef"),
		RecoveryCodes: verifier,
	}
	return state, broker, writer
}

func recoveryFormRequest(code, redirect string) *http.Request {
	form := url.Values{}
	if redirect != "" {
		form.Set(urlutil.QueryRedirectURI, redirect)
	}
	if code != "" {
		form.Set("recovery_code", code)
	}
	req := httptest.NewRequest(http.MethodPost, "/.pomerium/webauthn", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func assertHTTPStatus(t *testing.T, err error, want int) {
	t.Helper()
	var httpErr *httputil.HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *httputil.HTTPError with status %d, got %T: %v", want, err, err)
	}
	if httpErr.Status != want {
		t.Fatalf("HTTP status = %d, want %d (err: %v)", httpErr.Status, want, err)
	}
}

func TestHandleRecoveryCode_SuccessCompletesSessionRedirect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	manager := recoverycode.NewManager(recoverycode.NewMemoryStore(), recoverycode.WithBatchSize(4))
	_, codes, err := manager.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, broker, writer := newRecoveryTestState(t, manager)
	h := New(func(*http.Request) (*State, error) { return state, nil })

	rec := httptest.NewRecorder()
	req := recoveryFormRequest(codes[0], "https://app.example.com/")
	if err := h.handleRecoveryCode(rec, req, state); err != nil {
		t.Fatalf("handleRecoveryCode: %v", err)
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if loc := rec.Header().Get("Location"); loc != "https://app.example.com/" {
		t.Fatalf("Location = %q, want redirect URI", loc)
	}
	if broker.patchCalls != 1 {
		t.Fatalf("session Patch calls = %d, want 1", broker.patchCalls)
	}
	if writer.written == nil || writer.written.Id != "sess-1" {
		t.Fatalf("session handle not written: %+v", writer.written)
	}

	// The code was consumed exactly once: a replay is rejected by the MFA gate.
	rec2 := httptest.NewRecorder()
	err = h.handleRecoveryCode(rec2, recoveryFormRequest(codes[0], "https://app.example.com/"), state)
	assertHTTPStatus(t, err, http.StatusUnauthorized)
}

func TestHandleRecoveryCode_InvalidCode(t *testing.T) {
	t.Parallel()
	manager := recoverycode.NewManager(recoverycode.NewMemoryStore())
	if _, _, err := manager.IssueBatch(context.Background(), "user-1"); err != nil {
		t.Fatal(err)
	}
	state, _, _ := newRecoveryTestState(t, manager)
	h := New(func(*http.Request) (*State, error) { return state, nil })

	err := h.handleRecoveryCode(
		httptest.NewRecorder(),
		recoveryFormRequest("WRONG-CODE-0000", "https://app.example.com/"),
		state,
	)
	assertHTTPStatus(t, err, http.StatusUnauthorized)
}

func TestHandleRecoveryCode_ExpiredBatch(t *testing.T) {
	t.Parallel()
	clock := &recoveryFakeClock{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	manager := recoverycode.NewManager(
		recoverycode.NewMemoryStore(),
		recoverycode.WithBatchSize(2),
		recoverycode.WithBatchTTL(time.Hour),
		recoverycode.WithClock(clock),
	)
	ctx := context.Background()
	_, codes, err := manager.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(2 * time.Hour)

	state, _, _ := newRecoveryTestState(t, manager)
	h := New(func(*http.Request) (*State, error) { return state, nil })
	err = h.handleRecoveryCode(
		httptest.NewRecorder(),
		recoveryFormRequest(codes[0], "https://app.example.com/"),
		state,
	)
	assertHTTPStatus(t, err, http.StatusGone)
}

func TestHandleRecoveryCode_NotConfiguredAndMissingParams(t *testing.T) {
	t.Parallel()
	state, _, _ := newRecoveryTestState(t, nil)
	h := New(func(*http.Request) (*State, error) { return state, nil })

	err := h.handleRecoveryCode(
		httptest.NewRecorder(),
		recoveryFormRequest("ABCD-EFGH-JKMN", "https://app.example.com/"),
		state,
	)
	assertHTTPStatus(t, err, http.StatusNotImplemented)

	manager := recoverycode.NewManager(recoverycode.NewMemoryStore())
	state2, _, _ := newRecoveryTestState(t, manager)
	h2 := New(func(*http.Request) (*State, error) { return state2, nil })

	// Missing redirect URI.
	err = h2.handleRecoveryCode(httptest.NewRecorder(), recoveryFormRequest("ABCD-EFGH-JKMN", ""), state2)
	assertHTTPStatus(t, err, http.StatusBadRequest)

	// Missing recovery code.
	err = h2.handleRecoveryCode(
		httptest.NewRecorder(),
		recoveryFormRequest("", "https://app.example.com/"),
		state2,
	)
	assertHTTPStatus(t, err, http.StatusBadRequest)
}

// TestHandler_DispatchesRecoveryAction verifies the action switch routes
// action=recovery_code to the new branch through ServeHTTP. The request is
// signed with the state SharedKey so the shared URL validation passes.
func TestHandler_DispatchesRecoveryAction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	manager := recoverycode.NewManager(recoverycode.NewMemoryStore(), recoverycode.WithBatchSize(4))
	_, codes, err := manager.IssueBatch(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ := newRecoveryTestState(t, manager)
	h := New(func(*http.Request) (*State, error) { return state, nil })

	externalURL, err := url.Parse("https://proxy.example.com")
	if err != nil {
		t.Fatal(err)
	}
	state.AuthenticateURL = externalURL
	state.InternalAuthenticateURL = externalURL

	form := url.Values{}
	form.Set("action", "recovery_code")
	form.Set(urlutil.QueryRedirectURI, "https://app.example.com/")
	form.Set("recovery_code", codes[0])
	target := "https://proxy.example.com/.pomerium/webauthn?" + form.Encode()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// Sign the absolute request URL with the shared key, matching
	// middleware.ValidateRequestURL.
	signed := urlutil.NewSignedURL(state.SharedKey, req.URL).Sign()
	req.URL = signed
	req.RequestURI = signed.String()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("ServeHTTP status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "https://app.example.com/" {
		t.Fatalf("Location = %q", loc)
	}
}
