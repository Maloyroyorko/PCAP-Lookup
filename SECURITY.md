# Security policy

**Maintainer:** Maloy Roy Orko | Web Security Insights

## Supported release status

PCAP Lookup v1.0.0-rc.1 is a release candidate for local offline analysis. No stable release or production support commitment is in effect.

## Reporting a security concern

Contact the repository maintainer privately. Use GitHub private vulnerability reporting if it is enabled on the repository, or request a private reporting channel without including sensitive data in a public issue. Include the affected commit/version, expected and observed behavior, and a minimal synthetic example when available. Do not include private captures, credentials, personal data or live target information.

## Scope

Treat all imported captures as untrusted. Run locally, serve only the public directory, keep temporary files private, and use documented resource limits. Do not expose the candidate to untrusted remote users. The project does not perform active scanning, live capture, decryption or payload extraction.

See [security model](docs/security-model.md) and [deployment guide](docs/deployment.md).
