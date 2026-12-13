# Contributing

Requirements: Node.js 20 or newer.

```bash
npm test
npm run scan:safe
npm run scan:malicious
```

New rules need a unique ID, severity rationale, remediation advice, and positive/negative tests. Use inert fixtures with `example.invalid`; never commit real secrets, webhooks, or executable malware. Keep the scanner dependency-free and never execute scanned content.
