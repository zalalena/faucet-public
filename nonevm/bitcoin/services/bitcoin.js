"use strict"

// The faucet signs with its own WIF. A hosted RPC only broadcasts raw
// transactions; an indexed Testnet4 API supplies address UTXOs and status.
// Nothing here reads a Bitcoin Core data directory or scans a node.
const bitcoin = require("bitcoinjs-lib")
const ecc = require("tiny-secp256k1")
const { ECPairFactory } = require("ecpair")

bitcoin.initEccLib(ecc)
const ECPair = ECPairFactory(ecc)
const TESTNET_NETWORK = bitcoin.networks.testnet
const TESTNET4_CHAIN = "testnet4"
const SATOSHIS_PER_BTC = 100_000_000n

function required(name) {
  const value = String(process.env[name] || "").trim()
  if (!value) throw new Error(`${name} missing`)
  return value
}

function btcToSats(value) {
  const text = String(value).trim()
  if (!/^\d+(?:\.\d{1,8})?$/.test(text)) throw new Error("Invalid BTC amount")
  const [whole, fraction = ""] = text.split(".")
  return BigInt(whole) * SATOSHIS_PER_BTC + BigInt((fraction + "00000000").slice(0, 8))
}

function satsToBtc(sats) {
  const amount = BigInt(sats)
  return `${amount / SATOSHIS_PER_BTC}.${(amount % SATOSHIS_PER_BTC).toString().padStart(8, "0")}`
}

function validateTestnetAddress(address) {
  const text = String(address || "").trim()
  try { return { address: text, script: bitcoin.address.toOutputScript(text, TESTNET_NETWORK) } } catch (_) { return null }
}

function faucetKeyFromWif(wif) {
  try {
    const keyPair = ECPair.fromWIF(String(wif || "").trim(), TESTNET_NETWORK)
    if (!keyPair.compressed) throw new Error("uncompressed")
    return keyPair
  } catch (_) { throw new Error("BITCOIN_PRIVATE_KEY must be a compressed Testnet WIF") }
}

function addressFromKeyPair(keyPair) {
  const payment = bitcoin.payments.p2wpkh({ pubkey: keyPair.publicKey, network: TESTNET_NETWORK })
  if (!payment.address || !payment.output) throw new Error("Unable to derive faucet address")
  return { address: payment.address, output: payment.output }
}

function estimateVbytes(inputs, outputScripts) {
  return 11 + inputs * 68 + outputScripts.reduce((sum, script) => sum + 9 + script.length, 0)
}

function buildSignedTransaction({ keyPair, faucetPayment, recipient, targetSats, selected, feeRateSatVb, dustLimitSats }) {
  const total = selected.reduce((sum, utxo) => sum + BigInt(utxo.sats), 0n)
  if (!validateTestnetAddress(recipient)) throw new Error("Invalid Bitcoin Testnet4 address")
  const build = changeSats => {
    const psbt = new bitcoin.Psbt({ network: TESTNET_NETWORK })
    for (const utxo of selected) psbt.addInput({ hash: utxo.txid, index: utxo.vout, witnessUtxo: { script: faucetPayment.output, value: BigInt(utxo.sats) } })
    psbt.addOutput({ address: recipient, value: targetSats })
    if (changeSats > 0n) psbt.addOutput({ address: faucetPayment.address, value: changeSats })
    for (let index = 0; index < selected.length; index += 1) psbt.signInput(index, keyPair)
    psbt.finalizeAllInputs()
    return psbt.extractTransaction()
  }
  const provisional = build(BigInt(dustLimitSats))
  const requiredFee = BigInt(provisional.virtualSize() * feeRateSatVb)
  const changeSats = total - targetSats - requiredFee
  if (changeSats >= BigInt(dustLimitSats)) {
    const tx = build(changeSats)
    return { tx, total, changeSats, feeSats: total - targetSats - changeSats }
  }
  const tx = build(0n)
  const feeSats = total - targetSats
  if (feeSats < BigInt(tx.virtualSize() * feeRateSatVb)) throw new Error("Insufficient confirmed faucet UTXOs")
  return { tx, total, changeSats: 0n, feeSats }
}

function selectUtxos(utxos, targetSats, feeRateSatVb, recipientScript, changeScript, dustLimitSats) {
  const selected = []
  let total = 0n
  const available = utxos.filter(utxo => utxo.safe !== false && utxo.spendable !== false)
    .sort((a, b) => (a.sats > b.sats ? -1 : a.sats < b.sats ? 1 : a.txid.localeCompare(b.txid)))
  for (const utxo of available) {
    selected.push(utxo)
    total += utxo.sats
    const fee = BigInt(estimateVbytes(selected.length, [recipientScript, changeScript]) * feeRateSatVb)
    if (total >= targetSats + fee) return { selected, total, includeChange: total - targetSats - fee >= BigInt(dustLimitSats) }
  }
  throw new Error("Insufficient confirmed faucet UTXOs")
}

function excludeLockedUtxos(utxos, lockedOutpoints) { return utxos.filter(utxo => !lockedOutpoints.has(`${utxo.txid}:${utxo.vout}`)) }

function remoteUrl(value, name) {
  let endpoint
  try { endpoint = new URL(String(value || "").trim()) } catch (_) { throw new Error(`${name} must be an absolute HTTPS URL`) }
  if (endpoint.protocol !== "https:") throw new Error(`${name} must use HTTPS`)
  if (endpoint.hostname === "localhost" || endpoint.hostname === "::1" || /^127\./.test(endpoint.hostname)) throw new Error(`${name} must be a hosted endpoint, not a loopback address`)
  return endpoint
}

function optionalRpcHeaders(value) {
  const text = String(value || "").trim()
  if (!text) return {}
  let parsed
  try { parsed = JSON.parse(text) } catch (_) { throw new Error("BITCOIN_RPC_HEADERS_JSON must be a JSON object") }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") {
    throw new Error("BITCOIN_RPC_HEADERS_JSON must be a JSON object")
  }
  return Object.fromEntries(Object.entries(parsed).map(([key, item]) => [String(key), String(item)]))
}

async function request(url, options = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), Number(process.env.BITCOIN_RPC_TIMEOUT_MS || 15000))
  try { return await fetch(url, { ...options, signal: controller.signal }) } finally { clearTimeout(timer) }
}

class HostedBitcoinRpcClient {
  constructor(url, { auth, headers } = {}) {
    this.endpoint = remoteUrl(url, "BITCOIN_RPC_URL")
    this.currentUrl = this.endpoint.toString()
    this.auth = String(auth || "").trim()
    this.headers = optionalRpcHeaders(headers)
  }
  get displayUrl() {
    const endpoint = new URL(this.endpoint)
    return `${endpoint.protocol}//${endpoint.host}`
  }
  async call(method, params = []) {
    const endpoint = new URL(this.endpoint)
    const headers = { ...this.headers, "content-type": "application/json" }
    if (endpoint.username || endpoint.password) {
      headers.authorization = `Basic ${Buffer.from(`${decodeURIComponent(endpoint.username)}:${decodeURIComponent(endpoint.password)}`).toString("base64")}`
      endpoint.username = ""
      endpoint.password = ""
    } else if (this.auth) {
      headers.authorization = `Basic ${Buffer.from(this.auth).toString("base64")}`
    }
    const response = await request(endpoint, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: "zalalena-bitcoin", method, params }) })
    if (!response.ok) throw new Error(`Hosted Bitcoin RPC HTTP ${response.status}`)
    const payload = await response.json()
    if (payload.error) throw new Error(payload.error.message || "Hosted Bitcoin RPC error")
    return payload.result
  }
  async refresh() {
    const chain = await this.call("getblockchaininfo")
    if (chain?.chain !== TESTNET4_CHAIN) throw new Error(`Hosted Bitcoin RPC chain must be ${TESTNET4_CHAIN}`)
    return { chain }
  }
}

class BitcoinUtxoApiClient {
  constructor(url) { this.baseUrl = remoteUrl(url, "BITCOIN_UTXO_API_URL").toString().replace(/\/+$/, "") }
  url(path) { return `${this.baseUrl}/${path.replace(/^\/+/, "")}` }
  async json(path, options = {}) {
    const response = await request(this.url(path), { headers: { accept: "application/json", ...(options.headers || {}) }, ...options })
    if (!response.ok) throw new Error(`Bitcoin UTXO API HTTP ${response.status}`)
    return response.json()
  }
  async text(path, options = {}) {
    const response = await request(this.url(path), options)
    if (!response.ok) throw new Error(`Bitcoin UTXO API HTTP ${response.status}`)
    return response.text()
  }
  async getAddressUtxos(address, minConfirmations) {
    const [rows, tipText] = await Promise.all([this.json(`address/${encodeURIComponent(address)}/utxo`), this.text("blocks/tip/height")])
    const tipHeight = Number(tipText)
    if (!Array.isArray(rows) || !Number.isSafeInteger(tipHeight)) throw new Error("Bitcoin UTXO API response is invalid")
    return rows.filter(item => item?.status?.confirmed === true).map(item => ({
      txid: String(item.txid).toLowerCase(), vout: Number(item.vout), sats: BigInt(item.value),
      confirmations: Math.max(0, tipHeight - Number(item.status.block_height) + 1), safe: true, spendable: true
    })).filter(item => /^[0-9a-f]{64}$/.test(item.txid) && Number.isInteger(item.vout) && item.vout >= 0 && item.sats > 0n)
      .filter(item => item.confirmations >= minConfirmations)
  }
  async getFeeRate(target, fallback, maximum) {
    try {
      const estimates = await this.json("fee-estimates")
      const value = Number(estimates?.[String(target)] || estimates?.["6"] || 0)
      if (Number.isFinite(value) && value > 0) return Math.min(Math.max(1, Math.ceil(value)), maximum)
    } catch (_) {}
    return fallback
  }
  async getTransactionStatus(txid, minimumConfirmations) {
    const status = await this.json(`tx/${encodeURIComponent(txid)}/status`)
    if (status?.confirmed !== true) return { txid, confirmations: 0, confirmed: false, inMempool: true }
    const tipHeight = Number(await this.text("blocks/tip/height"))
    const confirmations = Math.max(0, tipHeight - Number(status.block_height) + 1)
    return { txid, confirmations, confirmed: confirmations >= minimumConfirmations, inMempool: false }
  }
}

class BitcoinTestnet4Service {
  constructor({ network, onUtxos }) {
    if (network.chain !== TESTNET4_CHAIN) throw new Error("Bitcoin service is restricted to Testnet4")
    this.keyPair = faucetKeyFromWif(required("BITCOIN_PRIVATE_KEY"))
    this.faucetPayment = addressFromKeyPair(this.keyPair)
    this.walletAddress = this.faucetPayment.address
    this.rpc = new HostedBitcoinRpcClient(network.rpc, {
      auth: process.env.BITCOIN_RPC_AUTH,
      headers: process.env.BITCOIN_RPC_HEADERS_JSON
    })
    this.fallbackRpc = String(process.env.BITCOIN_RPC_FALLBACK_URL || "").trim()
      ? new HostedBitcoinRpcClient(process.env.BITCOIN_RPC_FALLBACK_URL, {
        auth: process.env.BITCOIN_RPC_FALLBACK_AUTH,
        headers: process.env.BITCOIN_RPC_FALLBACK_HEADERS_JSON
      })
      : null
    this.primaryRpc = this.rpc
    this.utxoApi = new BitcoinUtxoApiClient(network.utxoApi)
    this.onUtxos = typeof onUtxos === "function" ? onUtxos : null
    this.minUtxoConfirmations = Number(process.env.MIN_UTXO_CONFIRMATIONS || 1)
    this.minTransactionConfirmations = Number(process.env.MIN_TRANSACTION_CONFIRMATIONS || 1)
    this.fallbackFeeRate = Number(process.env.BITCOIN_FEE_RATE_SAT_VB || 2)
    this.maximumFeeRate = Number(process.env.BITCOIN_MAX_FEE_RATE_SAT_VB || 100)
    this.feeTarget = Number(process.env.BITCOIN_FEE_TARGET_BLOCKS || 6)
    this.dustLimitSats = Number(process.env.BITCOIN_DUST_LIMIT_SATS || 294)
  }
  get currentRpc() { return this.rpc.displayUrl }
  get rpcProviders() {
    return [this.rpc, this.primaryRpc, this.fallbackRpc]
      .filter((provider, index, providers) => provider && providers.indexOf(provider) === index)
  }
  async checkProvider() {
    let lastError
    for (const provider of this.rpcProviders) {
      try {
        const result = await provider.refresh()
        this.rpc = provider
        return result
      } catch (err) { lastError = err }
    }
    throw lastError || new Error("All hosted Bitcoin RPC providers failed")
  }
  async callRpc(method, params = []) {
    let lastError
    for (const provider of this.rpcProviders) {
      try {
        const result = await provider.call(method, params)
        this.rpc = provider
        return result
      } catch (err) { lastError = err }
    }
    throw lastError || new Error("All hosted Bitcoin RPC providers failed")
  }
  async validateAddress(value) { return validateTestnetAddress(value)?.address || null }
  async getWalletUtxos() {
    const utxos = await this.utxoApi.getAddressUtxos(this.walletAddress, this.minUtxoConfirmations)
    await this.onUtxos?.(utxos)
    return utxos
  }
  async getWalletBalanceSats() { return (await this.getWalletUtxos()).reduce((total, utxo) => total + utxo.sats, 0n) }
  async getFeeRateSatVb() { return this.utxoApi.getFeeRate(this.feeTarget, this.fallbackFeeRate, this.maximumFeeRate) }
  async getTransactionStatus(txid) { return this.utxoApi.getTransactionStatus(txid, this.minTransactionConfirmations) }
  async sendBtc({ address, sats, getLockedOutpoints, onReserve, onBroadcast, onRelease }) {
    const recipient = await this.validateAddress(address)
    if (!recipient) throw new Error("Invalid Bitcoin Testnet4 address")
    if (recipient === this.walletAddress) throw new Error("Faucet source address cannot receive a faucet claim")
    const targetSats = BigInt(sats)
    const feeRate = await this.getFeeRateSatVb()
    const recipientInfo = validateTestnetAddress(recipient)
    const lockedOutpoints = new Set(await getLockedOutpoints?.() || [])
    const available = excludeLockedUtxos(await this.getWalletUtxos(), lockedOutpoints)
    const selection = selectUtxos(available, targetSats, feeRate, recipientInfo.script, this.faucetPayment.output, this.dustLimitSats)
    let reserved = false
    let broadcast = false
    await onReserve?.(selection.selected)
    reserved = true
    try {
      const signed = buildSignedTransaction({ keyPair: this.keyPair, faucetPayment: this.faucetPayment, recipient, targetSats, selected: selection.selected, feeRateSatVb: feeRate, dustLimitSats: this.dustLimitSats })
      const hex = signed.tx.toHex()
      try {
        const acceptance = await this.callRpc("testmempoolaccept", [[hex]])
        if (Array.isArray(acceptance) && acceptance[0]?.allowed === false) throw new Error(`Hosted Bitcoin RPC rejected transaction: ${acceptance[0]?.["reject-reason"] || "unknown"}`)
      } catch (err) { if (String(err.message).startsWith("Hosted Bitcoin RPC rejected")) throw err }
      let txid
      try {
        txid = String(await this.callRpc("sendrawtransaction", [hex])).toLowerCase()
      } catch (err) {
        // A timeout after the primary accepted the broadcast can make the
        // fallback report the same transaction already in its mempool.
        if (!/(already in mempool|txn-already-known|already known)/i.test(String(err.message))) throw err
        txid = signed.tx.getId()
      }
      if (txid !== signed.tx.getId()) throw new Error("Hosted Bitcoin RPC returned a mismatched transaction ID")
      broadcast = true
      await onBroadcast?.(txid, selection.selected)
      return { txid, feeSats: signed.feeSats, feeBtc: satsToBtc(signed.feeSats), changeSats: signed.changeSats, feeRateSatVb: feeRate, confirmations: 0, confirmed: false, inMempool: true }
    } catch (err) {
      if (reserved && !broadcast) await onRelease?.(selection.selected, err)
      throw err
    }
  }
}

function createBitcoinService({ network, onUtxos }) { return new BitcoinTestnet4Service({ network, onUtxos }) }

module.exports = { btcToSats, createBitcoinService, satsToBtc }
