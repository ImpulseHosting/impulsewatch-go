# impulsewatch-go

Official zero-dependency Go 1.21+ SDK (`v1.3.0`) for **[ImpulseWatch](https://impulsewatch.io)** — full-platform parity covering **5-region quorum uptime & probe locations**, **PostgreSQL/MySQL/Valkey database monitoring**, **Playwright Chrome synthetics**, **0-credit Live SRE Incident Diagnosis**, **75-vendor Vendor Radar**, **cookie-free RUM**, **Status Pages v2**, **Monitor Groups**, cron heartbeat wrapping (`WrapJob`), maintenance windows, Pulse & AI Intelligence, and constant-time `X-Impulse-Signature` webhook verification with **zero per-seat tax**.

**Links:** [Homepage](https://impulsewatch.io) · [Pricing](https://impulsewatch.io/pricing) · [Docs](https://docs.impulsewatch.io) ([SDK Reference](https://docs.impulsewatch.io/developers/sdks)) · [llms.txt](https://impulsewatch.io/llms.txt)

## Install

```bash
go get github.com/impulsehosting/impulsewatch-go@v1.3.0
```

## Quick Start

```go
watch := impulsewatch.New(impulsewatch.Config{}) // reads IMPULSEWATCH_API_KEY

err := watch.WrapJob(ctx, os.Getenv("WORKER_HB_TOKEN"), func(ctx context.Context) error {
    return runSettlementBatch(ctx)
})

ok := impulsewatch.VerifyWebhookSignature(rawBody, r.Header.Get("X-Impulse-Signature"), secret)
```

## AI Intelligence Methods (6)

- `watch.GetIntelligenceStatus(ctx)` — Inspect AI allowances and AI Data Terms state
- `watch.ListAnomalies(ctx, status, limit, kind...)` — List Stage 1 anomalies & TLS/DNS/header drifts
- `watch.ListBriefs(ctx, limit, filters...)` — Retrieve AI root cause briefs & setup audits (`BriefFilter{IncidentID, AnomalyID, DeployID}`)
- `watch.Analyze(ctx, payload)` — Trigger AI root cause & deploy regression analysis
- `watch.RecordDeploy(ctx, payload)` — Record a release marker
- `watch.AuditSetup(ctx, payload)` — Audit runtime/infrastructure configs against live telemetry
- `watch.AskPulse(ctx, payload)` — Query ImpulseWatch Pulse with optional fingerprint caching (`cache_key`, `bypass_cache`, `ephemeral`)

## Database Monitoring Methods (8) & Server Agents

- `watch.ListDatabases(ctx)` — List monitored PostgreSQL, MySQL/MariaDB, and Valkey/Redis databases, quota, and collector allowlist IPs
- `watch.GetDatabase(ctx, id, "24h")` — Inspect live telemetry snapshot, applied optimizations, dismissed/resurfaced query history, and trends
- `watch.TestDatabaseConnection(ctx, payload)` — Test TLS connection without storing credentials
- `watch.CreateDatabase(ctx, payload)` — Register a Remote TLS or Outbound Agent-Push database monitor (`alert_preset`: `standard` / `intermediate` / `full`)
- `watch.UpdateDatabase(ctx, id, payload)` — Update Warning vs Critical rules, `notify_on_warning`, applied optimizations, or dismissed queries
- `watch.PollDatabase(ctx, id)` — Trigger an immediate Remote TLS snapshot poll
- `watch.RunDatabaseCommand(ctx, id, payload)` — Execute read-only diagnostics or host-locked ephemeral Admin commands
- `watch.DeleteDatabase(ctx, id)` — Remove a monitored database
- `watch.ListAgents(ctx)` — List Linux Server Monitoring Agents and Pro+ quota state

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
