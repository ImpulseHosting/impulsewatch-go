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
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.3.0")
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
	req.Header.Set("User-Agent", "impulsewatch-go-sdk/1.3.0")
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

// GetDashboardOverview returns fleet-wide availability, average latency, and recent incidents.
func (c *Client) GetDashboardOverview(ctx context.Context, rangeStr ...string) (map[string]any, error) {
	rg := "7d"
	if len(rangeStr) > 0 && strings.TrimSpace(rangeStr[0]) != "" {
		rg = strings.TrimSpace(rangeStr[0])
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/dashboard/overview?range="+url.QueryEscape(rg), nil, &out)
	return out, err
}

// ListLocations returns all active global Post-Quantum mTLS probe regions and the probe IPs feed URL.
func (c *Client) ListLocations(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/locations", nil, &out)
	return out, err
}

// ListMonitors retrieves all monitors in the authenticated organization.
func (c *Client) ListMonitors(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/monitors", nil, &out)
	return out, err
}

// GetMonitor fetches a single monitor by ID.
func (c *Client) GetMonitor(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/monitors/"+seg, nil, &out)
	return out, err
}

// CreateMonitor creates a new monitor in the authenticated organization.
func (c *Client) CreateMonitor(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/monitors", payload, &out)
	return out, err
}

// UpdateMonitor partially updates an existing monitor.
func (c *Client) UpdateMonitor(ctx context.Context, monitorID string, payload map[string]any) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPatch, "/v1/monitors/"+seg, payload, &out)
	return out, err
}

// DeleteMonitor permanently deletes a monitor.
func (c *Client) DeleteMonitor(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodDelete, "/v1/monitors/"+seg, nil, &out)
	return out, err
}

// PauseMonitor temporarily pauses checks for a monitor.
func (c *Client) PauseMonitor(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/monitors/"+seg+"/pause", map[string]any{}, &out)
	return out, err
}

// ResumeMonitor resumes scheduled checks for a paused monitor.
func (c *Client) ResumeMonitor(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/monitors/"+seg+"/resume", map[string]any{}, &out)
	return out, err
}

// TestMonitor triggers an immediate multi-region live probe test for a monitor.
func (c *Client) TestMonitor(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/monitors/"+seg+"/test", map[string]any{}, &out)
	return out, err
}

// GetMonitorMetrics returns time-series latency and check results for a monitor.
func (c *Client) GetMonitorMetrics(ctx context.Context, monitorID string, rangeStr ...string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	rg := "24h"
	if len(rangeStr) > 0 && strings.TrimSpace(rangeStr[0]) != "" {
		rg = strings.TrimSpace(rangeStr[0])
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/monitors/"+seg+"/metrics?range="+url.QueryEscape(rg), nil, &out)
	return out, err
}

// GetMonitorSLA returns 24h/7d/30d/90d monotonic SLA percentages for a monitor.
func (c *Client) GetMonitorSLA(ctx context.Context, monitorID string) (map[string]any, error) {
	seg, err := safeSegment(monitorID, "monitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/monitors/"+seg+"/sla", nil, &out)
	return out, err
}

// ListIncidents returns recent incidents for the organization.
func (c *Client) ListIncidents(ctx context.Context, limit int) (map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/incidents?limit="+strconv.Itoa(limit), nil, &out)
	return out, err
}

// DiagnoseIncident runs an instant 0-credit Live SRE Incident Diagnosis (UUID or INC-XXXX).
func (c *Client) DiagnoseIncident(ctx context.Context, incidentID string) (map[string]any, error) {
	seg, err := safeSegment(incidentID, "incidentID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/incidents/"+seg+"/diagnose", nil, &out)
	return out, err
}

// AcknowledgeIncident acknowledges an open incident and pauses remaining escalation tiers.
func (c *Client) AcknowledgeIncident(ctx context.Context, incidentID, note string) (map[string]any, error) {
	seg, err := safeSegment(incidentID, "incidentID")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if strings.TrimSpace(note) != "" {
		body["note"] = note
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/incidents/"+seg+"/acknowledge", body, &out)
	return out, err
}

// ListAlertChannels lists all configured alert channels.
func (c *Client) ListAlertChannels(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/alert-channels", nil, &out)
	return out, err
}

// ListEscalationPolicies lists all escalation ladders.
func (c *Client) ListEscalationPolicies(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/escalation-policies", nil, &out)
	return out, err
}

// ListStatusPages lists all Cloudflare Edge Status Pages v2.
func (c *Client) ListStatusPages(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/status-pages", nil, &out)
	return out, err
}

// ListMaintenanceWindows lists active and scheduled maintenance windows.
func (c *Client) ListMaintenanceWindows(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/maintenance-windows", nil, &out)
	return out, err
}

// DeleteMaintenanceWindow cancels or removes a maintenance window.
func (c *Client) DeleteMaintenanceWindow(ctx context.Context, windowID string) (map[string]any, error) {
	seg, err := safeSegment(windowID, "windowID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodDelete, "/v1/maintenance-windows/"+seg, nil, &out)
	return out, err
}

// ListAuditLogs lists workspace audit log events.
func (c *Client) ListAuditLogs(ctx context.Context, limit int, category, q string) (map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	params := url.Values{}
	params.Set("limit", strconv.Itoa(limit))
	if strings.TrimSpace(category) != "" {
		params.Set("category", strings.TrimSpace(category))
	}
	if strings.TrimSpace(q) != "" {
		params.Set("q", strings.TrimSpace(q))
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/audit-log?"+params.Encode(), nil, &out)
	return out, err
}

// ListScheduledReports lists automated scheduled SLA reports.
func (c *Client) ListScheduledReports(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/scheduled-reports", nil, &out)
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

// ListVendorCatalog returns the 75/75 live-verified Vendor Radar catalog.
func (c *Client) ListVendorCatalog(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/vendor-radar/catalog", nil, &out)
	return out, err
}

// ListVendorMonitors returns subscribed Vendor Radar monitors.
func (c *Client) ListVendorMonitors(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/vendor-radar/monitors", nil, &out)
	return out, err
}

// CreateVendorMonitor subscribes to an external vendor in Vendor Radar.
func (c *Client) CreateVendorMonitor(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/vendor-radar/monitors", payload, &out)
	return out, err
}

// DeleteVendorMonitor removes a Vendor Radar subscription.
func (c *Client) DeleteVendorMonitor(ctx context.Context, vendorMonitorID string) (map[string]any, error) {
	seg, err := safeSegment(vendorMonitorID, "vendorMonitorID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodDelete, "/v1/vendor-radar/monitors/"+seg, nil, &out)
	return out, err
}

// ListVendorEvents lists recent external vendor outage and maintenance events.
func (c *Client) ListVendorEvents(ctx context.Context, limit int) (map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/vendor-radar/events?limit="+strconv.Itoa(limit), nil, &out)
	return out, err
}

// GetVendorSuggestions auto-detects external vendors from workspace monitors and DNS records.
func (c *Client) GetVendorSuggestions(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/vendor-radar/suggestions", nil, &out)
	return out, err
}

// ListVendorEarlyWarnings lists active 3-pillar Early Warning Signals.
func (c *Client) ListVendorEarlyWarnings(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/vendor-radar/early-warnings", nil, &out)
	return out, err
}

// ListSynthetics lists configured Playwright Headless Chromium synthetic monitors.
func (c *Client) ListSynthetics(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/synthetics", nil, &out)
	return out, err
}

// CreateSynthetic creates a Playwright Headless Chromium page-speed or transaction monitor.
func (c *Client) CreateSynthetic(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/synthetics", payload, &out)
	return out, err
}

// ListSyntheticRuns lists recent Chrome synthetic runs.
func (c *Client) ListSyntheticRuns(ctx context.Context, limit int) (map[string]any, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/synthetics/runs?limit="+strconv.Itoa(limit), nil, &out)
	return out, err
}

// TriggerSyntheticRun triggers an immediate on-demand Chrome synthetic run.
func (c *Client) TriggerSyntheticRun(ctx context.Context, syntheticID string) (map[string]any, error) {
	seg, err := safeSegment(syntheticID, "syntheticID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodPost, "/v1/synthetics/"+seg+"/run", map[string]any{}, &out)
	return out, err
}

// ListRumSites lists configured cookie-free RUM sites.
func (c *Client) ListRumSites(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/rum/sites", nil, &out)
	return out, err
}

// GetRumSummary returns Core Web Vitals and Apdex analytics for a RUM site.
func (c *Client) GetRumSummary(ctx context.Context, siteID string, rangeStr ...string) (map[string]any, error) {
	seg, err := safeSegment(siteID, "siteID")
	if err != nil {
		return nil, err
	}
	rg := "7d"
	if len(rangeStr) > 0 && strings.TrimSpace(rangeStr[0]) != "" {
		rg = strings.TrimSpace(rangeStr[0])
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodGet, "/v1/rum/sites/"+seg+"/summary?range="+url.QueryEscape(rg), nil, &out)
	return out, err
}

// ListGroups lists Monitor Groups in the organization.
func (c *Client) ListGroups(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/groups", nil, &out)
	return out, err
}

// CreateGroup creates a Monitor Group.
func (c *Client) CreateGroup(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodPost, "/v1/groups", payload, &out)
	return out, err
}

// DeleteGroup removes a Monitor Group.
func (c *Client) DeleteGroup(ctx context.Context, groupID string) (map[string]any, error) {
	seg, err := safeSegment(groupID, "groupID")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.DoJSON(ctx, http.MethodDelete, "/v1/groups/"+seg, nil, &out)
	return out, err
}
