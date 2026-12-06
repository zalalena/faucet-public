# Public security boundary

This repository includes only generic controls required by a self-hosted faucet: request validation, CAPTCHA verification, origin checks, bounded rate limiting, transaction locks, and optional local SQLite state.

It deliberately excludes production credentials, private threat feeds, provider/ASN blocklists, production telemetry, incident records, deployment topology, and operational response rules. The public provider-policy matcher is intentionally empty. Deployers are responsible for their own lawful abuse-prevention policy, privacy notice, and edge protection.

Treat all configuration as deployment-specific. Use a fresh testnet signer and separate credentials for every installation.

Advertising is disabled in this release. The public source does not load advertising assets from the original production domain.
