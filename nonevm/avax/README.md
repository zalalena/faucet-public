# Avalanche P-Chain Fuji Faucet

This faucet sends Fuji test AVAX on Avalanche's non-EVM Platform Chain (P-Chain). It accepts only `P-fuji1...` recipient addresses.

## Setup

1. Install dependencies with `npm install`.
2. In `.env`, set `AVAX_PCHAIN_MNEMONIC` to a new, dedicated 12- or 24-word BIP-39 recovery phrase. Never use a personal or mainnet wallet phrase.
3. The faucet derives P-Chain account `m/44'/9000'/0'/0/0` by default; this can be changed with `AVAX_PCHAIN_DERIVATION_PATH` if your dedicated wallet uses another account or address index. Fund that account's `P-fuji1...` address with Fuji AVAX, including enough balance for transaction fees and the configured reserve.
4. Start the server with `npm start`.

The faucet uses `https://api.avax-test.network`, Fuji network ID `5`, and nAVAX precision (9 decimal places). Never use a mainnet key in this testnet service.
