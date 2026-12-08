// Package impulsewatch provides a zero-dependency Go SDK for ImpulseWatch
// uptime monitoring, cron heartbeat wrapping, maintenance windows, and webhook
// signature verification.
package impulsewatch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIBaseURL       = "https://api.impulsewatch.io"
	DefaultHeartbeatBaseURL = "https://hb.impulsewatch.io"
)

var safeSegmentRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

// APIError represents a non-2xx HTTP response from the ImpulseWatch API.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("impulsewatch: HTTP %d: %s", e.Status, e.Message)
}

// SignWebhookPayload computes the `X-Impulse-Signature` header (`sha256=<hex>`).
func SignWebhookPayload(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature verifies an incoming `X-Impulse-Signature` header in constant time.
func VerifyWebhookSignature(payload []byte, signatureHeader, secret string) bool {
	if secret == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	expected := SignWebhookPayload(secret, payload)
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(signatureHeader)))
}

// Config configures a Client instance.
type Config struct {
	APIKey           string
	BaseURL          string
	HeartbeatBaseURL string
	HTTPClient       *http.Client
}

// Client is a concurrency-safe ImpulseWatch REST & Heartbeat client.
type Client struct {
	apiKey           string
	baseURL          string
	heartbeatBaseURL string
	httpClient       *http.Client
}

// New constructs a Client, falling back to IMPULSEWATCH_API_KEY when Config.APIKey is empty.
func New(cfg Config) *Client {
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("IMPULSEWATCH_API_KEY"))
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultAPIBaseURL
	}
	hb := strings.TrimRight(strings.TrimSpace(cfg.HeartbeatBaseURL), "/")
	if hb == "" {
		hb = DefaultHeartbeatBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{
		apiKey:           key,
		baseURL:          base,
		heartbeatBaseURL: hb,
		httpClient:       hc,
	}
}

func safeSegment(val, label string) (string, error) {
	clean := strings.TrimSpace(val)
	if !safeSegmentRE.MatchString(clean) || strings.Contains(clean, "..") {
		return "", fmt.Errorf("impulsewatch: invalid %s", label)
	}
	return url.PathEscape(clean), nil
}

// PingHeartbeat sends a heartbeat ping for a cron/background job monitor.
func (c *Client) PingHeartbeat(ctx context.Context, token, status string, duration time.Duration, message string) error {
	seg, err := safeSegment(token, "heartbeat token")
	if err != nil {
		return err
	}
	q := url.Values{}
	if status != "" && status != "ok" {
		q.Set("status", status)
	}
	if duration > 0 {
		q.Set("duration_ms", strconv.FormatInt(duration.Milliseconds(), 10))
	}
	if message != "" {
		if len(message) > 200 {
			message = message[:200]
		}
		q.Set("msg", message)
	}
	endpoint := c.heartbeatBaseURL + "/ping/" + seg
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.0.0")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Message: "heartbeat ping failed"}
	}
	return nil
}

// WrapJob executes fn and pings the heartbeat monitor upon clean completion.
func (c *Client) WrapJob(ctx context.Context, token string, fn func(context.Context) error) error {
	start := time.Now()
	if err := fn(ctx); err != nil {
		return err
	}
	return c.PingHeartbeat(ctx, token, "ok", time.Since(start), "")
}

// DoJSON performs an authenticated JSON request against the ImpulseWatch Control Plane API.
func (c *Client) DoJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	if c.apiKey == "" {
		return errors.New("impulsewatch: API key is required")
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.0.0")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rawResp, &errPayload)
		msg := errPayload.Error
		if msg == "" {
			msg = errPayload.Message
		}
		if msg == "" {
			msg = strings.TrimSpace(string(rawResp))
		}
		return &APIError{Status: resp.StatusCode, Message: msg}
	}
	if out != nil && len(rawResp) > 0 {
		return json.Unmarshal(rawResp, out)
	}
	return nil
}

// ListMonitors retrieves all monitors in the authenticated organization.
func (c *Client) ListMonitors(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/monitors", nil, &out)
	return out, err
}

// CreateMaintenanceWindow opens a maintenance window (ideal for CI/CD deploy hooks).
func (c *Client) CreateMaintenanceWindow(ctx context.Context, title string, startsAt, endsAt time.Time, monitorIDs []string, message string) (map[string]any, error) {
	var out map[string]any
	payload := map[string]any{
		"title":       title,
		"starts_at":   startsAt.UTC().Format(time.RFC3339),
		"ends_at":     endsAt.UTC().Format(time.RFC3339),
		"monitor_ids": monitorIDs,
		"message":     message,
	}
	err := c.DoJSON(ctx, http.MethodPost, "/v1/maintenance-windows", payload, &out)
	return out, err
}
