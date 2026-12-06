# ZalalenA Bitcoin Testnet4 Faucet

This faucet runs without Bitcoin Core or local blockchain data. The backend keeps the dedicated compressed Testnet4 WIF private, builds and signs P2WPKH transactions locally, and sends only final raw transactions to a hosted Bitcoin-Core-compatible RPC.

An indexed Testnet4 UTXO API independently supplies faucet-address UTXOs, fee estimates, transaction confirmation, and balance reconciliation. No local wallet, chain scan, or local RPC endpoint is used.

## Preserved faucet protections

CAPTCHA, cooldowns, IP/ASN and datacenter abuse controls, claim queue, per-wallet lock, Telegram monitoring, debit/payout logs, fee/change calculation, and existing SQLite claim history remain in place.

SQLite additionally stores observed faucet UTXOs, balance snapshots, UTXO reservations, and locally signed payout transaction records. A reservation is created before signing and remains unavailable after a broadcast or an uncertain restart, preventing an accidental double spend.

## Configuration

Keep the existing `.env` and private key. Add these two values to its secure deployment environment (never put provider keys in `config/network.js`):

```dotenv
BITCOIN_RPC_URL=https://your-hosted-testnet4-rpc.example/v1/your-secret-key
BITCOIN_UTXO_API_URL=https://blockstream.info/testnet4/api
```

`BITCOIN_RPC_URL` may point to any HTTPS, Bitcoin-Core-compatible hosted Testnet4 provider, including Alchemy or another provider. It must expose `getblockchaininfo` and `sendrawtransaction`; `testmempoolaccept` is optional. Use `BITCOIN_RPC_AUTH` for Basic authentication or `BITCOIN_RPC_HEADERS_JSON` for an API-key/Bearer header when the provider requires it. No provider name or credential is embedded in application code.

The UTXO endpoint is independently configurable and must support the Blockstream/Esplora REST shapes `address/{address}/utxo`, `blocks/tip/height`, `fee-estimates`, and `tx/{txid}/status`. This separation lets the RPC and indexer be changed independently.

Set `BITCOIN_RPC_FALLBACK_URL` to an independent provider for automatic RPC failover. The configured deployment uses Tatum as primary and Alchemy Testnet4 as fallback. Provider URLs are redacted to their host names in logs and public status responses.

## Deploy

1. Back up the existing SQLite database and `.env` using your normal backup procedure. This release does not migrate or delete either one.
2. Add the two hosted-provider settings above and retain every existing setting.
3. Install exact dependencies and run the offline test suite:

   ```bash
   pnpm install --frozen-lockfile
   pnpm run check
   pnpm test
   ```

4. Restart the faucet service. Startup verifies that the hosted RPC reports exactly `testnet4`, then reconciles unfinished reservations through the UTXO API. Check `/health` and make one small supervised Testnet4 claim.
5. Only after the hosted deployment and a real payout have been verified, use `deploy/disable-bitcoin-core-testnet4.sh` on the VPS to stop the retired Core service and remove its chain data. The script requires an explicit typed confirmation and is never run by the faucet or installer.

## Operational notes

- Do not expose `BITCOIN_PRIVATE_KEY`, RPC URLs, SQLite files, or API keys.
- A UTXO API outage leaves existing reservations locked rather than risking a second payout. They are reconciled when the API returns.
- Confirmation monitoring is asynchronous. Claims are returned as pending after broadcast, then marked confirmed by the UTXO API and reported to Telegram.
