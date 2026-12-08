# impulsewatch-go

Official zero-dependency Go SDK for **ImpulseWatch** — uptime monitoring, cron heartbeat wrapping (`WrapJob`), maintenance windows, and constant-time `X-Impulse-Signature` webhook verification.

Docs: https://docs.impulsewatch.io/developers/sdks

## Install

```bash
go get github.com/impulsehosting/impulsewatch-go@v1.0.0
```

## Quick Start

```go
watch := impulsewatch.New(impulsewatch.Config{}) // reads IMPULSEWATCH_API_KEY

err := watch.WrapJob(ctx, os.Getenv("WORKER_HB_TOKEN"), func(ctx context.Context) error {
    return runSettlementBatch(ctx)
})

ok := impulsewatch.VerifyWebhookSignature(rawBody, r.Header.Get("X-Impulse-Signature"), secret)
```

## License

MIT — Practical Objects, LLC dba Impulse Hosting.
