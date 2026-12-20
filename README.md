# impulsewatch-go

Official zero-dependency Go SDK for **ImpulseWatch** — uptime monitoring, cron heartbeat wrapping (`WrapJob`), maintenance windows, AI Intelligence, and constant-time `X-Impulse-Signature` webhook verification.

Docs: https://docs.impulsewatch.io/developers/sdks

## Install

```bash
go get github.com/impulsehosting/impulsewatch-go@v1.1.0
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

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
