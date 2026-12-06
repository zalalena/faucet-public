# Security policy

This repository is a testnet-faucet reference implementation. It must not be deployed with a production wallet, key, mnemonic, database, telemetry token, or credential.

## Before deployment

- Create a dedicated, funded **testnet-only** signer for each service.
- Keep `.env` in a secret manager and verify it is ignored by Git.
- Use a managed database or local runtime data directory outside source control.
- Configure a reverse proxy, TLS, request limits, CAPTCHA, monitoring, and an incident response process appropriate for your deployment.
- Review public RPC providers' terms and replace public endpoints with private credentials through environment variables where supported.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Contact the repository maintainer privately and include the affected service, reproduction steps, impact, and a safe proof of concept.
