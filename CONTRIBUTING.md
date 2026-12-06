# Contributing

Thank you for improving this testnet faucet reference project.

## Before opening a pull request

1. Do not add private keys, mnemonics, `.env` files, database files, logs, provider credentials, or production infrastructure.
2. Keep every faucet testnet-only. Do not add mainnet signers or funded mainnet endpoints.
3. Run `node scripts/check-syntax.js` from the repository root.
4. If you alter a service's dependencies, update its matching lockfile using the same package manager.
5. Document new configuration keys in that service's `.env.example` and in `docs/INSTALLATION.md` when they affect setup.

## Security changes

Use conventional, reviewable controls such as address validation, CAPTCHA, bounded rate limits, and transaction locks. Do not commit proprietary threat feeds, production heuristics, customer data, or incident-response rules.
