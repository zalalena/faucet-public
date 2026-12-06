# ZalalenA Cardano Preprod Faucet

This service sends test ADA (`tADA`) on Cardano Preprod. It uses the Evolution SDK with Blockfrost's Preprod endpoint and the SDK's `preprod` chain preset (network ID `0`, network magic `1`).

It runs independently on port `3150` by default. The existing SUI service remains on port `3040`.

## Configuration

Copy `.env.example` to `.env` and set the required values in a secret manager or protected deployment environment:

- `BLOCKFROST_API_KEY`: a Blockfrost **Preprod** project ID.
- `CARDANO_WALLET_MNEMONIC`: the faucet's dedicated **24-word** Cardano Preprod recovery phrase. The SDK derives account `0`, payment index `0`, and stake index `0` from it at runtime. That derived wallet must be funded on Preprod.
- Existing CAPTCHA/session secrets remain required: `TURNSTILE_SECRET`, `VERIFY_SECRET`, `HCAPTCHA_SITEKEY`, and `HCAPTCHA_SECRET_KEY`.

Never place the mnemonic in browser code or source control. Store it in a VPS secret manager or protected `.env`; the backend is the only process that reads it.

## Install and verify

```powershell
pnpm install --frozen-lockfile
pnpm run check
pnpm test
pnpm start
```

## Transaction behavior

For each approved claim, the service re-queries the faucet wallet's UTXOs through Blockfrost, asks Evolution SDK to build a tADA payment, estimates the Cardano protocol fee, signs with the backend payment key, submits the CBOR transaction, then waits for Preprod confirmation. The existing transaction queue serializes payouts so an already-selected UTXO cannot be used by a concurrent claim.

The configured explorer is `https://preprod.cardanoscan.io`; transaction URLs use `/transaction/<tx-hash>`.
