# impulsewatch-go

Official zero-dependency Go 1.21+ SDK (`v1.1.0`) for **[ImpulseWatch](https://impulsewatch.io)** — the all-in-one platform uniting **5-region quorum uptime** (Post-Quantum mTLS 1.3), **Playwright Chrome synthetics**, **0-credit Live SRE Incident Diagnosis** ("What happened?" + "How to fix it"), **75-vendor Vendor Radar**, **Status Pages v2**, cron heartbeat wrapping (`WrapJob`), maintenance windows, AI Intelligence, and constant-time `X-Impulse-Signature` webhook verification with **zero per-seat tax**.

**Links:** [Homepage](https://impulsewatch.io) · [Pricing](https://impulsewatch.io/pricing) · [Docs](https://docs.impulsewatch.io) ([SDK Reference](https://docs.impulsewatch.io/developers/sdks)) · [llms.txt](https://impulsewatch.io/llms.txt)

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
