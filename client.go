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
	suffix := ""
	switch cleanStatus := strings.ToLower(strings.TrimSpace(status)); cleanStatus {
	case "", "ok", "0":
		suffix = ""
	case "fail", "start", "log":
		suffix = "/" + cleanStatus
	default:
		if code, convErr := strconv.Atoi(cleanStatus); convErr == nil && code >= 1 && code <= 255 {
			suffix = "/" + strconv.Itoa(code)
		}
	}
	q := url.Values{}
	if duration > 0 {
		q.Set("duration_ms", strconv.FormatInt(duration.Milliseconds(), 10))
	}
	endpoint := c.heartbeatBaseURL + "/ping/" + seg + suffix
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var bodyReader io.Reader
	if message != "" {
		if len(message) > 200 {
			message = message[:200]
		}
		bodyReader = strings.NewReader(message)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.2.0")
	if bodyReader != nil {
		req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}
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
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.2.0")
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

// BriefFilter configures optional query filters for ListBriefs.
type BriefFilter struct {
	IncidentID string
	AnomalyID  string
	DeployID   string
}

// CreateMaintenanceWindow opens a maintenance window (ideal for CI/CD deploy hooks).
func (c *Client) CreateMaintenanceWindow(ctx context.Context, name string, startsAt, endsAt time.Time, monitorIDs []string, message string) (map[string]any, error) {
	if monitorIDs == nil {
		monitorIDs = []string{}
	}
	var out map[string]any
	payload := map[string]any{
		"name":        name,
		"starts_at":   startsAt.UTC().Format(time.RFC3339),
		"ends_at":     endsAt.UTC().Format(time.RFC3339),
		"monitor_ids": monitorIDs,
	}
	if message != "" {
		payload["message"] = message
	}
	err := c.DoJSON(ctx, http.MethodPost, "/v1/maintenance-windows", payload, &out)
	return out, err
}

// GetIntelligenceStatus returns workspace AI Intelligence status, allowances, and consent state.
func (c *Client) GetIntelligenceStatus(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/intelligence/status", nil, &out)
	return out, err
}

// ListAnomalies retrieves Stage 1 statistical anomalies and configuration/security drifts.
func (c *Client) ListAnomalies(ctx context.Context, status string, limit int, kind ...string) (map[string]any, error) {
	if status == "" {
		status = "open"
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := url.Values{}
	q.Set("status", status)
	q.Set("limit", strconv.Itoa(limit))
	if len(kind) > 0 && strings.TrimSpace(kind[0]) != "" {
		q.Set("kind", strings.TrimSpace(kind[0]))
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/anomalies?"+q.Encode(), nil, &out)
	return out, err
}

// ListBriefs retrieves persisted AI Intelligence root cause briefs and setup audits.
func (c *Client) ListBriefs(ctx context.Context, limit int, filters ...BriefFilter) (map[string]any, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if len(filters) > 0 {
		f := filters[0]
		if strings.TrimSpace(f.IncidentID) != "" {
			q.Set("incident_id", strings.TrimSpace(f.IncidentID))
		}
		if strings.TrimSpace(f.AnomalyID) != "" {
			q.Set("anomaly_id", strings.TrimSpace(f.AnomalyID))
		}
		if strings.TrimSpace(f.DeployID) != "" {
			q.Set("deploy_id", strings.TrimSpace(f.DeployID))
		}
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/intelligence/briefs?"+q.Encode(), nil, &out)
	return out, err
}

// Analyze triggers an on-demand AI root cause analysis (reuses correlated brief within 30m for 0 credits).
func (c *Client) Analyze(ctx context.Context, payload map[string]any) (map[string]any, error) {
	req := map[string]any{"trigger_source": "sdk_go"}
	for k, v := range payload {
		req[k] = v
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/intelligence/analyze", req, &out)
	return out, err
}

// RecordDeploy logs a release event for AI post-deploy regression correlation.
func (c *Client) RecordDeploy(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/deploys", payload, &out)
	return out, err
}

// AuditSetup cross-checks scrubbed infrastructure/runtime config snippets against live monitor telemetry.
func (c *Client) AuditSetup(ctx context.Context, payload map[string]any) (map[string]any, error) {
	req := map[string]any{"trigger_source": "sdk_go"}
	for k, v := range payload {
		req[k] = v
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/intelligence/audit-setup", req, &out)
	return out, err
}

// AskPulse invokes ImpulseWatch Pulse with optional fingerprint caching (cache_key, bypass_cache, ephemeral).
func (c *Client) AskPulse(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/intelligence/copilot", payload, &out)
	return out, err
}

// ListAgents returns enrolled Linux Server Monitoring Agents and plan quota metadata.
func (c *Client) ListAgents(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/agents", nil, &out)
	return out, err
}

// ListDatabases returns all monitored PostgreSQL, MySQL/MariaDB, and Valkey/Redis databases, quota, and collector allowlist IPs.
func (c *Client) ListDatabases(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/databases", nil, &out)
	return out, err
}

// GetDatabase returns a single monitored database, its latest telemetry snapshot, alert rules, and trend points.
func (c *Client) GetDatabase(ctx context.Context, databaseID string, rangeStr ...string) (map[string]any, error) {
	seg, err := safeSegment(databaseID, "databaseID")
	if err != nil {
		return nil, err
	}
	rg := "24h"
	if len(rangeStr) > 0 {
		switch rangeStr[0] {
		case "6h", "24h", "7d", "30d":
			rg = rangeStr[0]
		}
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/databases/"+seg+"?range="+url.QueryEscape(rg), nil, &out)
	return out, err
}

// TestDatabaseConnection validates a PostgreSQL, MySQL/MariaDB, or Valkey/Redis TLS connection without saving credentials.
func (c *Client) TestDatabaseConnection(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/databases/test", payload, &out)
	return out, err
}

// CreateDatabase registers a new Remote TLS or Outbound Agent-Push database monitor.
func (c *Client) CreateDatabase(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/databases", payload, &out)
	return out, err
}

// UpdateDatabase updates database settings, Warning vs Critical alert_rules / alert_preset, applied optimizations, or dismissed queries.
func (c *Client) UpdateDatabase(ctx context.Context, databaseID string, payload map[string]any) (map[string]any, error) {
	seg, err := safeSegment(databaseID, "databaseID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPatch, "/v1/databases/"+seg, payload, &out)
	return out, err
}

// DeleteDatabase removes a monitored database and its stored telemetry snapshots.
func (c *Client) DeleteDatabase(ctx context.Context, databaseID string) (map[string]any, error) {
	seg, err := safeSegment(databaseID, "databaseID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodDelete, "/v1/databases/"+seg, nil, &out)
	return out, err
}

// PollDatabase triggers an immediate live telemetry poll for a Remote TLS database.
func (c *Client) PollDatabase(ctx context.Context, databaseID string) (map[string]any, error) {
	seg, err := safeSegment(databaseID, "databaseID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/databases/"+seg+"/poll", map[string]any{}, &out)
	return out, err
}

// RunDatabaseCommand executes a read-only diagnostic command or host-locked ephemeral Admin DDL/maintenance command.
func (c *Client) RunDatabaseCommand(ctx context.Context, databaseID string, payload map[string]any) (map[string]any, error) {
	seg, err := safeSegment(databaseID, "databaseID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/databases/"+seg+"/psql", payload, &out)
	return out, err
}
