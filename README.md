# logscrub

Zero-dependency local **Application Logging Security & PII-Leak Auditor** across 7 languages — catches logging `Authorization` headers, passwords, raw `req.body`/`req.headers`, `process.env`, `sessionId`, and PCI/PII fields with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/logscrub --demo
npx @farryq/logscrub src/ --sarif --output logscrub.sarif
```

## License
MIT
