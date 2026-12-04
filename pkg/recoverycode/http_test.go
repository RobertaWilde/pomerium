package recoverycode

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func httpPost(t *testing.T, server *httptest.Server, path string, payload any) (int, map[string]any, []byte) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(server.URL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	return resp.StatusCode, decoded, raw
}

func httpGet(t *testing.T, server *httptest.Server, path string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Get(server.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	return resp.StatusCode, decoded
}

func TestHTTP_IssueRedeemReplayStatus(t *testing.T) {
	t.Parallel()
	m := NewManager(NewMemoryStore(), WithBatchSize(4))
	server := httptest.NewServer(NewHTTPHandler(m))
	defer server.Close()

	status, body, _ := httpPost(t, server, "/recovery-codes/batches", map[string]any{"user_id": "u1"})
	if status != http.StatusCreated {
		t.Fatalf("issue status = %d body=%s", status, body)
	}
	batch, ok := body["batch"].(map[string]any)
	if !ok || batch["id"] == "" || batch["status"] != "active" {
		t.Fatalf("unexpected batch payload: %v", body["batch"])
	}
	codesRaw, ok := body["codes"].([]any)
	if !ok || len(codesRaw) != 4 {
		t.Fatalf("codes = %v", body["codes"])
	}
	code := codesRaw[0].(string)

	status, redeemBody, _ := httpPost(t, server, "/recovery-codes/redeem", map[string]any{"user_id": "u1", "code": code})
	if status != http.StatusOK {
		t.Fatalf("redeem status = %d body=%s", status, redeemBody)
	}
	if redeemBody["outcome"] != "redeemed" || redeemBody["redeemed"] != true {
		t.Fatalf("unexpected redeem body: %v", redeemBody)
	}
	newCodes, _ := redeemBody["new_codes"].([]any)
	if len(newCodes) != 4 {
		t.Fatalf("new_codes = %v", redeemBody["new_codes"])
	}
	if redeemBody["rotated"] != true {
		t.Fatalf("expected rotated=true: %v", redeemBody)
	}

	// Idempotent replay over HTTP.
	status, replayBody, _ := httpPost(t, server, "/recovery-codes/redeem", map[string]any{"user_id": "u1", "code": code})
	if status != http.StatusOK {
		t.Fatalf("replay status = %d body=%s", status, replayBody)
	}
	if replayBody["outcome"] != "already_redeemed" || replayBody["already_used"] != true {
		t.Fatalf("replay body unexpected: %v", replayBody)
	}

	// Status reflects the current active (rotated) batch with 4 codes.
	status, statusBody := httpGet(t, server, "/recovery-codes/status?user_id=u1")
	if status != http.StatusOK {
		t.Fatalf("status endpoint = %d", status)
	}
	stats, _ := statusBody["stats"].(map[string]any)
	if stats["remaining_codes"].(float64) != 4 || stats["used_codes"].(float64) != 1 {
		t.Fatalf("unexpected stats: %v", stats)
	}

	// Invalid code -> 401.
	status, errBody, _ := httpPost(t, server, "/recovery-codes/redeem", map[string]any{"user_id": "u1", "code": "NOPE-NOPE-NOPE"})
	if status != http.StatusUnauthorized {
		t.Fatalf("invalid code status = %d body=%v", status, errBody)
	}

	// Missing user -> 400.
	status, _, _ = httpPost(t, server, "/recovery-codes/batches", map[string]any{})
	if status != http.StatusBadRequest {
		t.Fatalf("missing user status = %d, want 400", status)
	}

	// Malformed JSON -> 400.
	resp, err := http.Post(server.URL+"/recovery-codes/redeem", "application/json", strings.NewReader("{not-json"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", resp.StatusCode)
	}
}

func TestHTTP_ExpiredBatchReturns410(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	m := NewManager(NewMemoryStore(), WithBatchSize(2), WithBatchTTL(time.Hour), WithClock(clock))
	server := httptest.NewServer(NewHTTPHandler(m))
	defer server.Close()

	status, body, _ := httpPost(t, server, "/recovery-codes/batches", map[string]any{"user_id": "exp"})
	if status != http.StatusCreated {
		t.Fatalf("issue status %d", status)
	}
	codes := body["codes"].([]any)
	clock.Advance(2 * time.Hour)

	status, errBody, _ := httpPost(t, server, "/recovery-codes/redeem", map[string]any{"user_id": "exp", "code": codes[0]})
	if status != http.StatusGone {
		t.Fatalf("expired redeem status = %d body=%v, want 410", status, errBody)
	}
}

func TestHTTP_UserIDFuncFromSession(t *testing.T) {
	t.Parallel()
	m := NewManager(NewMemoryStore(), WithBatchSize(3))
	h := NewHTTPHandler(m,
		WithHTTPPrefix("/mfa/recovery"),
		WithHTTPUserIDFunc(func(r *http.Request) (string, error) {
			return r.Header.Get("X-Authenticated-User"), nil
		}),
	)
	server := httptest.NewServer(h)
	defer server.Close()

	body := map[string]any{}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/mfa/recovery/batches", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Authenticated-User", "session-user-42")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("issue with session user status = %d body=%s", resp.StatusCode, raw)
	}
	if remaining, err := m.Remaining(context.Background(), "session-user-42"); err != nil || remaining != 3 {
		t.Fatalf("session user remaining = (%d,%v)", remaining, err)
	}
}

func TestHTTP_MethodNotAllowed(t *testing.T) {
	t.Parallel()
	m := NewManager(NewMemoryStore())
	server := httptest.NewServer(NewHTTPHandler(m))
	defer server.Close()
	resp, err := http.Post(server.URL+"/recovery-codes/status", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST on GET route status = %d, want 405", resp.StatusCode)
	}
}
