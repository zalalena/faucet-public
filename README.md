# ZalalenA Faucet

Reference implementations for a multi-network testnet faucet platform. The repository contains one EVM faucet and 15 native non-EVM faucet services. It is intended for test networks only.

## Included services

- **EVM:** configurable EVM testnet faucet with network-specific views and transaction queueing.
- **Non-EVM:** Aptos, Avalanche P-Chain, Bitcoin Testnet4, Cardano Preprod, Celestia Mocha, Cosmos testnet, Movement, NEAR, Solana Devnet, Starknet Sepolia, Stellar Testnet, Sui Testnet, TON Testnet, TRON (Shasta/Nile), and XRPL Testnet.

Each service has its own `package.json`, configuration, views, and `.env.example`. Runtime data is deliberately created locally and is never committed.

## Quick start

1. Install Node.js 22 LTS or later and native build tooling required by `better-sqlite3`.
2. Choose one service, for example `evm` or `nonevm/aptos`.
3. Copy `.env.example` to `.env`, then provide a **new, testnet-only** funded signer and any optional provider or CAPTCHA credentials.
4. Install using the lockfile: `npm ci`.
5. Run `npm start` (or `node server.js` where no start script is defined).

See [installation documentation](docs/INSTALLATION.md) and [security guidance](SECURITY.md) before exposing a service publicly.

Contributors should read [CONTRIBUTING.md](CONTRIBUTING.md), the [public security boundary](docs/SECURITY-BOUNDARIES.md), and the [release checklist](docs/RELEASE-CHECKLIST.md).

For grant or sponsorship applications, see the editable [funding brief](FUNDING.md).

## Repository safety

This public repository intentionally excludes production environment files, signing keys, mnemonics, provider credentials, databases, operational logs, reverse-proxy deployment files, proof-of-work code, proprietary abuse-detection lists, and incident-response rules. Generic safeguards required to run a faucet remain. Do not reuse a production signer or any credential from another environment.

## License

[MIT](LICENSE)
