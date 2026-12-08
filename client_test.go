package impulsewatch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookSignatureRoundTrip(t *testing.T) {
	payload := []byte(`{"event":"incident.opened"}`)
	sig := SignWebhookPayload("whsec_go_test", payload)
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("unexpected signature prefix: %s", sig)
	}
	if !VerifyWebhookSignature(payload, sig, "whsec_go_test") {
		t.Fatalf("expected signature verification to pass")
	}
	if VerifyWebhookSignature(payload, sig, "wrong") {
		t.Fatalf("expected wrong secret to fail")
	}
}

func TestWrapJobAndListMonitors(t *testing.T) {
	pings := 0
	var seenAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/ping/"):
			pings++
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/v1/monitors":
			seenAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"monitors":[{"id":"m1"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cl := New(Config{
		APIKey:           "iw_go_test",
		BaseURL:          ts.URL,
		HeartbeatBaseURL: ts.URL,
		HTTPClient:       ts.Client(),
	})

	if err := cl.WrapJob(context.Background(), "hb_go_1", func(context.Context) error {
		time.Sleep(2 * time.Millisecond)
		return nil
	}); err != nil {
		t.Fatalf("WrapJob ok failed: %v", err)
	}
	if pings != 1 {
		t.Fatalf("expected 1 ping, got %d", pings)
	}

	if err := cl.WrapJob(context.Background(), "hb_go_1", func(context.Context) error {
		return errors.New("boom")
	}); err == nil {
		t.Fatalf("expected error from failing job")
	}
	if pings != 1 {
		t.Fatalf("expected no ping on failing job, got %d", pings)
	}

	res, err := cl.ListMonitors(context.Background())
	if err != nil {
		t.Fatalf("ListMonitors failed: %v", err)
	}
	if seenAuth != "Bearer iw_go_test" || res["monitors"] == nil {
		t.Fatalf("unexpected auth/monitors: auth=%q res=%+v", seenAuth, res)
	}
}
