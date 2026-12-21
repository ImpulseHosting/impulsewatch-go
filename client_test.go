package impulsewatch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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

func TestIntelligenceMethods(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	cl := New(Config{
		APIKey:     "iw_go_ai",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})

	ctx := context.Background()
	if _, err := cl.GetIntelligenceStatus(ctx); err != nil {
		t.Fatalf("GetIntelligenceStatus: %v", err)
	}
	if _, err := cl.ListAnomalies(ctx, "open", 10, "latency_spike"); err != nil {
		t.Fatalf("ListAnomalies: %v", err)
	}
	if _, err := cl.ListBriefs(ctx, 5, BriefFilter{IncidentID: "inc_1", AnomalyID: "an_1", DeployID: "dep_1"}); err != nil {
		t.Fatalf("ListBriefs: %v", err)
	}
	if _, err := cl.Analyze(ctx, map[string]any{"incident_id": "inc_1"}); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if _, err := cl.RecordDeploy(ctx, map[string]any{"service": "api"}); err != nil {
		t.Fatalf("RecordDeploy: %v", err)
	}
	if _, err := cl.AuditSetup(ctx, map[string]any{"files": []map[string]any{{"filename": "nginx.conf", "content": "server {}"}}}); err != nil {
		t.Fatalf("AuditSetup: %v", err)
	}

	want := []string{
		"GET /v1/intelligence/status",
		"GET /v1/anomalies?kind=latency_spike&limit=10&status=open",
		"GET /v1/intelligence/briefs?anomaly_id=an_1&deploy_id=dep_1&incident_id=inc_1&limit=5",
		"POST /v1/intelligence/analyze",
		"POST /v1/deploys",
		"POST /v1/intelligence/audit-setup",
	}
	if len(paths) != len(want) {
		t.Fatalf("expected %d requests, got %d: %v", len(want), len(paths), paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("req %d: got %q want %q", i, paths[i], want[i])
		}
	}
}

func TestHeartbeatFailStartAndMaintenanceWindowContract(t *testing.T) {
	type captured struct {
		Method      string
		Path        string
		RawQuery    string
		ContentType string
		Body        string
	}
	var seen []captured
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen = append(seen, captured{
			Method:      r.Method,
			Path:        r.URL.Path,
			RawQuery:    r.URL.RawQuery,
			ContentType: r.Header.Get("Content-Type"),
			Body:        string(raw),
		})
		_, _ = w.Write([]byte(`{"id":"mw_1","name":"DB Upgrade"}`))
	}))
	defer ts.Close()

	cl := New(Config{
		APIKey:           "iw_go_contract",
		BaseURL:          ts.URL,
		HeartbeatBaseURL: ts.URL,
		HTTPClient:       ts.Client(),
	})

	ctx := context.Background()
	if err := cl.PingHeartbeat(ctx, "hb_go_1", "fail", 250*time.Millisecond, "connection reset"); err != nil {
		t.Fatalf("PingHeartbeat fail: %v", err)
	}
	if err := cl.PingHeartbeat(ctx, "hb_go_1", "start", 0, ""); err != nil {
		t.Fatalf("PingHeartbeat start: %v", err)
	}
	if _, err := cl.CreateMaintenanceWindow(ctx, "DB Upgrade", time.Now().UTC(), time.Now().UTC().Add(time.Hour), nil, ""); err != nil {
		t.Fatalf("CreateMaintenanceWindow: %v", err)
	}

	if len(seen) != 3 {
		t.Fatalf("expected 3 calls, got %d", len(seen))
	}
	if seen[0].Path != "/ping/hb_go_1/fail" || seen[0].Body != "connection reset" || seen[0].ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected fail ping: %+v", seen[0])
	}
	if strings.Contains(seen[0].RawQuery, "status=") || strings.Contains(seen[0].RawQuery, "msg=") {
		t.Fatalf("fail ping leaked status/msg in query: %q", seen[0].RawQuery)
	}
	if seen[1].Path != "/ping/hb_go_1/start" {
		t.Fatalf("unexpected start ping: %+v", seen[1])
	}
	var mwBody map[string]any
	if err := json.Unmarshal([]byte(seen[2].Body), &mwBody); err != nil {
		t.Fatalf("invalid maintenance window JSON: %v", err)
	}
	if mwBody["name"] != "DB Upgrade" {
		t.Fatalf("expected name='DB Upgrade', got %+v", mwBody)
	}
	if _, hasTitle := mwBody["title"]; hasTitle {
		t.Fatalf("maintenance window must not send legacy title field: %+v", mwBody)
	}
	if !strings.Contains(seen[2].Body, `"monitor_ids":[]`) {
		t.Fatalf("expected monitor_ids:[] (not null), got %s", seen[2].Body)
	}
}

func TestDatabaseMonitoringAndPulseMethods(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	cl := New(Config{APIKey: "iw_go_db", BaseURL: ts.URL, HTTPClient: ts.Client()})
	ctx := context.Background()

	if _, err := cl.ListDatabases(ctx); err != nil {
		t.Fatalf("ListDatabases: %v", err)
	}
	if _, err := cl.GetDatabase(ctx, "db_1", "7d"); err != nil {
		t.Fatalf("GetDatabase: %v", err)
	}
	if _, err := cl.TestDatabaseConnection(ctx, map[string]any{"engine": "mysql", "dsn": "mysql://ro:pw@db.example.com:3306/app?sslmode=require"}); err != nil {
		t.Fatalf("TestDatabaseConnection: %v", err)
	}
	if _, err := cl.CreateDatabase(ctx, map[string]any{"name": "Prod MySQL", "engine": "mysql", "alert_preset": "intermediate"}); err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}
	if _, err := cl.UpdateDatabase(ctx, "db_1", map[string]any{"alert_preset": "full"}); err != nil {
		t.Fatalf("UpdateDatabase: %v", err)
	}
	if _, err := cl.PollDatabase(ctx, "db_1"); err != nil {
		t.Fatalf("PollDatabase: %v", err)
	}
	if _, err := cl.RunDatabaseCommand(ctx, "db_1", map[string]any{"command": "\\di", "read_only": true}); err != nil {
		t.Fatalf("RunDatabaseCommand: %v", err)
	}
	if _, err := cl.DeleteDatabase(ctx, "db_1"); err != nil {
		t.Fatalf("DeleteDatabase: %v", err)
	}
	if _, err := cl.AskPulse(ctx, map[string]any{"message": "Diagnose", "cache_key": "db_diag:db_1:x", "ephemeral": true}); err != nil {
		t.Fatalf("AskPulse: %v", err)
	}
	if _, err := cl.ListAgents(ctx); err != nil {
		t.Fatalf("ListAgents: %v", err)
	}

	want := []string{
		"GET /v1/databases",
		"GET /v1/databases/db_1?range=7d",
		"POST /v1/databases/test",
		"POST /v1/databases",
		"PATCH /v1/databases/db_1",
		"POST /v1/databases/db_1/poll",
		"POST /v1/databases/db_1/psql",
		"DELETE /v1/databases/db_1",
		"POST /v1/intelligence/copilot",
		"GET /v1/agents",
	}
	if len(paths) != len(want) {
		t.Fatalf("got %d calls %v, want %d", len(paths), paths, len(want))
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("call[%d] = %q, want %q", i, paths[i], want[i])
		}
	}
}
