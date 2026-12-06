# Installation

## Prerequisites

- Node.js 22 LTS or later.
- A C/C++ toolchain supported by Node.js for `better-sqlite3`.
- A separate testnet wallet for the service being run.

## Install a service

Every faucet is independently installable:

```sh
cd evm                     # or: cd nonevm/aptos
cp .env.example .env
npm ci
npm start
```

On Windows, copy `.env.example` to `.env` with File Explorer or PowerShell. Do not commit the resulting `.env` file.

Some package manifests use `node server.js` directly instead of an `npm start` script. Use `npm run check` when available, or run `node --check` for the service entry point.

## Configuration

`.env.example` documents all configuration keys discovered by the service. Required signer variables vary by chain: for example, `PRIVATE_KEY` for EVM, `APTOS_PRIVATE_KEY` for Aptos, or `TON_FAUCET_MNEMONIC` for TON. Generate new testnet-only values; never paste a mainnet or production credential.

The EVM configuration uses public fallback RPC endpoints. For reliable deployments, set a dedicated RPC provider per chain through a reviewed configuration change or a deployment-specific secret manager.

## Runtime data

SQLite files and logs are generated at runtime in each service's `data/` directory. They are ignored by Git and intentionally absent from this release. Back up and rotate this data according to your own privacy policy.

## Deployment note

No production reverse-proxy or process-manager configuration is included. Configure your own TLS, process supervision, service account, firewall rules, and secret delivery for the target environment.
