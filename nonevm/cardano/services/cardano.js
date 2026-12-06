"use strict"

/*
 * Cardano Preprod adapter.
 *
 * The Evolution SDK is ESM-only while the faucet remains CommonJS, so the
 * import is deliberately deferred until startup.  This module is the only
 * place that knows about Cardano provider and signing APIs.
 */
const PREPROD_NETWORK_ID = 0
const LOVELACE_PER_ADA = 1_000_000n

function required(name) {
  const value = String(process.env[name] || "").trim()
  if (!value) throw new Error(`${name} missing`)
  return value
}

function requiredMnemonic() {
  const mnemonic = required("CARDANO_WALLET_MNEMONIC")
  const words = mnemonic.split(/\s+/).filter(Boolean)

  if (words.length !== 24) {
    throw new Error("CARDANO_WALLET_MNEMONIC must contain exactly 24 words")
  }

  return mnemonic
}

function asAda(lovelace) {
  return Number(lovelace) / Number(LOVELACE_PER_ADA)
}

async function createCardanoService({ network, confirmationTimeoutMs }) {
  const {
    Address,
    Assets,
    Client,
    TransactionHash,
    preprod
  } = await import("@evolution-sdk/evolution")

  if (preprod.networkMagic !== network.networkMagic || preprod.id !== PREPROD_NETWORK_ID) {
    throw new Error("Cardano SDK Preprod network configuration mismatch")
  }

  const client = Client.make(preprod)
    .withBlockfrost({
      baseUrl: network.providerUrl,
      projectId: required("BLOCKFROST_API_KEY")
    })
    .withSeed({
      mnemonic: requiredMnemonic(),
      accountIndex: 0,
      paymentIndex: 0,
      stakeIndex: 0,
      addressType: "Base"
    })

  const walletAddress = Address.toBech32(await client.address())

  function validateAddress(value) {
    const addressText = String(value || "").trim()
    if (!addressText.startsWith("addr_test1")) return null

    try {
      const address = Address.fromBech32(addressText)
      return Address.getNetworkId(address) === PREPROD_NETWORK_ID
        ? address
        : null
    } catch (_) {
      return null
    }
  }

  async function getWalletUtxos() {
    return client.getWalletUtxos()
  }

  async function getWalletBalanceLovelace() {
    const utxos = await getWalletUtxos()
    return utxos.reduce((total, utxo) => total + utxo.assets.lovelace, 0n)
  }

  async function checkProvider() {
    return client.getProtocolParameters()
  }

  async function sendAda({ address, lovelace }) {
    const recipient = validateAddress(address)
    if (!recipient) throw new Error("Invalid Cardano Preprod address")
    if (typeof lovelace !== "bigint" || lovelace <= 0n) {
      throw new Error("Claim amount must be positive lovelace")
    }

    // build() reads fresh UTXOs, applies deterministic coin selection,
    // calculates the protocol fee, and returns change to the faucet wallet.
    const built = await client
      .newTx()
      .payToAddress({
        address: recipient,
        assets: Assets.fromLovelace(lovelace)
      })
      .build()

    const feeLovelace = await built.estimateFee()
    const signed = await built.sign()
    const hash = await signed.submit()
    const confirmed = await client.awaitTx(hash, 3_000, confirmationTimeoutMs)

    if (!confirmed) throw new Error("Cardano transaction confirmation timed out")

    return {
      hash: TransactionHash.toHex(hash),
      feeLovelace,
      feeAda: asAda(feeLovelace),
      confirmed
    }
  }

  return {
    walletAddress,
    validateAddress,
    getWalletUtxos,
    getWalletBalanceLovelace,
    checkProvider,
    sendAda,
    asAda,
    lovelacePerAda: LOVELACE_PER_ADA
  }
}

module.exports = {
  LOVELACE_PER_ADA,
  createCardanoService
}
