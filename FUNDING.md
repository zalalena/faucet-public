# Funding Brief — ZalalenA Faucet

## Overview

ZalalenA Faucet is an open-source, multi-network testnet faucet platform. It provides a shared operational foundation for distributing test assets to developers across EVM networks and 15 native non-EVM ecosystems.

The project is released under the MIT License so that network communities, developer tooling teams, hackathon organizers, and infrastructure operators can deploy, adapt, and improve it.

## Problem

Testnet access is often fragmented. Developers must locate different faucet interfaces, understand network-specific address formats, and work around inconsistent availability or unclear claim policies. Small network teams may also lack a reusable, security-conscious implementation for operating a public faucet.

## Solution

ZalalenA Faucet provides an implementation-first foundation for operating testnet faucets:

- One EVM faucet implementation with configurable network views and transaction handling.
- Fifteen native non-EVM faucet services: Aptos, Avalanche P-Chain, Bitcoin Testnet4, Cardano Preprod, Celestia Mocha, Cosmos testnet, Movement, NEAR, Solana Devnet, Starknet Sepolia, Stellar Testnet, Sui Testnet, TON Testnet, TRON testnets, and XRPL Testnet.
- Per-service environment templates, package manifests, and lockfiles.
- Generic safeguards for CAPTCHA verification, address validation, rate limits, cooldowns, and transaction locking.
- Public installation, security-boundary, contribution, and release documentation.

## Why funding matters

Funding would allow the project to move from a reusable codebase to a more reliable public-good service and ecosystem resource. The primary need is not mainnet liquidity; it is sustainable engineering, testnet wallet operations, monitoring, documentation, and community support.

## Proposed use of funds

Funding may be allocated across the following workstreams:

1. Reliability and infrastructure — resilient testnet RPC access, monitoring, alerting, backups, and deployment automation.
2. Security and quality — dependency maintenance, independent review, automated tests, abuse-resistance improvements, and responsible-disclosure operations.
3. Network maintenance — updating network parameters, wallet formats, transaction logic, and public documentation as testnets evolve.
4. Developer experience — clearer error messages, API documentation, accessibility, localized onboarding, and integration examples.
5. Community operations — contributor coordination, issue triage, support for hackathons, and transparent public progress reports.

## Milestones

### Milestone 1 — Reproducible public release

- Complete clean-install and dependency-audit verification.
- Publish release notes, contribution workflow, and security reporting channel.
- Establish automated checks for syntax, configuration safety, and secret scanning.

### Milestone 2 — Operator-ready deployments

- Provide documented deployment profiles for self-hosted operators.
- Add health checks and service-level operational guidance.
- Validate all supported faucet services against their active testnet environments.

### Milestone 3 — Developer and ecosystem adoption

- Publish integration examples and an API usage guide where applicable.
- Improve onboarding and support documentation for each supported network.
- Report transparent progress against reliability, maintenance, and community milestones.

## Open-source commitment

The public repository excludes production secrets, wallet keys, databases, operational logs, proprietary threat intelligence, and deployment credentials. Generic controls necessary to safely operate a faucet remain available for review and improvement.

Funding recipients should publish milestone updates, explain material changes in scope, and keep security-sensitive operational details private.

## Resources

- [Project README](README.md)
- [Installation guide](docs/INSTALLATION.md)
- [Security boundary](docs/SECURITY-BOUNDARIES.md)
- [Security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)

## Contact

- Email: faucet@zalalena.com
- Telegram: https://t.me/zalalena
- GitHub: https://github.com/zalalena/faucet-public

For grant inquiries, technical discussions, partnerships, and collaboration, please contact us through the channels above.
