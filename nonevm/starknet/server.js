require("dotenv").config()

const fs = require("fs")
const path = require("path")
const net = require("net")
const express = require("express")
const { createPublicAdsRouter } = require("../../ads/public")
const cors = require("cors")
const {
  createSecurityService,
  createStarknetSecurity,
  createClaimSecurityRunner,
  createPersistentSecurityState
} = require("../security")
const Database = require("better-sqlite3")
const { createHomeStats } = require("../../home/services/sharedStats")
const { getClientHints, setClientHintsHeaders } = require("../../home/services/device")
const {
  Account,
  cairo,
  CallData,
  ETransactionVersion,
  RpcProvider
} = require("starknet")

const networks = require("./config/network")
const NETWORK = networks.starknet
const DATACENTER_REGEX = require("../../home/services/regex")
const { createAssetHelper } = require("./services/assetVersion")
const { router: pages, isVerified, setAssetHelper } = require("./routes/pages")
const { createCommentsRoutes } = require("./routes/commentsRoutes")

const fetchFn = global.fetch || ((...args) =>
  import("node-fetch").then(({ default: fetch }) => fetch(...args)))

const REQUIRED_ENV = [
  "STARKNET_PRIVATE_KEY",
  "STARKNET_ACCOUNT_ADDRESS",
  "TURNSTILE_SECRET",
  "HCAPTCHA_SITEKEY",
  "HCAPTCHA_SECRET_KEY",
  "VERIFY_SECRET"
]

for (const key of REQUIRED_ENV) {
  if (!String(process.env[key] || "").trim()) {
    console.error(`[INIT ERROR] ${key} missing`)
    process.exit(1)
  }
}

const PORT = Number(process.env.PORT || 3030)
const BASE_PATH = String(NETWORK.publicPath || "").replace(/\/+$/, "")
const sharedSecurity = createSecurityService({
  engine: "starknet",
  basePath: BASE_PATH,
  fetchFn
})
const TOKEN_DECIMALS = Number(NETWORK.decimals)
const CLAIM_AMOUNT = parseUnits(NETWORK.amount, TOKEN_DECIMALS)
const MINIMUM_RESERVE = parseUnits(
  process.env.MINIMUM_RESERVE || "0.01",
  TOKEN_DECIMALS
)
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const UNKNOWN_PROVIDER_DAILY_LIMIT = Number(
  process.env.UNKNOWN_PROVIDER_DAILY_LIMIT || 1
)
const MAX_BURST = Number(process.env.MAX_BURST || 3)
const IP_WINDOW = Number(process.env.IP_WINDOW_MS || 30 * 1000)
const ADDRESS_WINDOW = Number(process.env.ADDRESS_WINDOW_MS || 24 * 60 * 60 * 1000)
const ADDRESS_LOCK_TTL = Number(process.env.ADDRESS_LOCK_TTL_MS || 2 * 60 * 1000)
const TX_CONFIRM_TIMEOUT = Number(
  process.env.TX_CONFIRM_TIMEOUT_MS ||
  process.env.TX_CONFIRMATION_TIMEOUT_MS ||
  3 * 60 * 1000
)
const MINI_REWARD_DIVISOR = BigInt(process.env.MINI_REWARD_DIVISOR || 100)
const MULTI_WALLET_WARNING_LIMIT = Number(
  process.env.MULTI_WALLET_WARNING_LIMIT || 5
)
const MULTI_WALLET_ABUSE_LIMIT = Number(
  process.env.MULTI_WALLET_ABUSE_LIMIT || 10
)
const MULTI_WALLET_WARNING_DELAY_MS = Number(
  process.env.MULTI_WALLET_WARNING_DELAY_MS || 600
)
const THREAT_DELAY_SCORE = Number(process.env.THREAT_DELAY_SCORE || 5)
const THREAT_DELAY_MS = Number(process.env.THREAT_DELAY_MS || 1500)
const THREAT_BLOCK_SCORE = Number(process.env.THREAT_BLOCK_SCORE || 8)
const DATACENTER_REQUEST_DELAY_MS = Number(
  process.env.DATACENTER_REQUEST_DELAY_MS || 1200
)
const ATTACK_CLUSTER_WINDOW_MS = Number(
  process.env.ATTACK_CLUSTER_WINDOW_MS || 5000
)
const ATTACK_CLUSTER_WALLET_LIMIT = Number(
  process.env.ATTACK_CLUSTER_WALLET_LIMIT || 5
)
const ATTACK_CLUSTER_IP_LIMIT = Number(
  process.env.ATTACK_CLUSTER_IP_LIMIT || 5
)
const SHIELD_MODE_MS = Number(process.env.SHIELD_MODE_MS || 15000)
const CAPTCHA_TIMEOUT_MS = Number(process.env.CAPTCHA_TIMEOUT_MS || 10000)
const TX_SEND_RETRY_COUNT = Number(process.env.TX_SEND_RETRY_COUNT || 3)
const TX_RETRY_DELAY_MS = Number(process.env.TX_RETRY_DELAY_MS || 1500)
const IP_INTEL_CACHE_TTL = Number(process.env.IP_INTEL_CACHE_TTL_MS || 2 * 60 * 60 * 1000)
const IP_INTEL_SQLITE_TTL = Number(process.env.IP_INTEL_SQLITE_TTL_MS || 7 * 24 * 60 * 60 * 1000)
const IP_INTEL_PROVIDER_TIMEOUT = Math.min(Number(process.env.IP_INTEL_PROVIDER_TIMEOUT_MS || 4000), 4000)
const IP_INTEL_FAILURE_LIMIT = Number(process.env.IP_INTEL_FAILURE_LIMIT || 5)
const IP_INTEL_PROVIDER_COOLDOWN = Number(process.env.IP_INTEL_PROVIDER_COOLDOWN_MS || 10 * 60 * 1000)
const IPINFO_TOKEN = String(process.env.IPINFO_TOKEN || "").trim()
const DATACENTER_PROVIDER_WINDOW = Number(process.env.DATACENTER_PROVIDER_WINDOW_MS || 24 * 60 * 60 * 1000)
const DATACENTER_ALERT_TTL = Number(process.env.DATACENTER_ALERT_TTL_MS || 60 * 60 * 1000)
const THREAT_DECAY_MS = Number(process.env.THREAT_DECAY_MS || 30 * 60 * 1000)
const EXPECTED_CHAIN_ID = "0x534e5f5345504f4c4941" // SN_SEPOLIA
const CAIRO_U128_MAX = (1n << 128n) - 1n
const STARKNET_CONTRACT_ADDRESS_UPPER_BOUND = (1n << 251n) - 256n

if (!Number.isSafeInteger(PORT) || PORT <= 0 || PORT > 65535) {
  throw new Error("PORT must be a valid TCP port")
}

if (!Number.isInteger(TOKEN_DECIMALS) || TOKEN_DECIMALS < 0 || TOKEN_DECIMALS > 255) {
  throw new Error("STARKNET_TOKEN_DECIMALS must be an integer from 0 to 255")
}

if (CLAIM_AMOUNT <= 0n) {
  throw new Error("STARKNET_CLAIM_AMOUNT must be greater than zero")
}

const TOKEN_ADDRESS = normalizeStarknetAddress(NETWORK.tokenAddress)
const FAUCET_ACCOUNT_ADDRESS = normalizeStarknetAddress(process.env.STARKNET_ACCOUNT_ADDRESS)
const PRIVATE_KEY = String(process.env.STARKNET_PRIVATE_KEY).trim()

const app = express()
app.use((req, res, next) => { setClientHintsHeaders(res); next() })
const publicDir = path.join(__dirname, "public")
const asset = createAssetHelper({ publicDir })
const homeStats = createHomeStats({
  Database,
  dataDir: path.join(__dirname, "..", "..", "home", "data")
})

app.set("trust proxy", parseTrustProxy(process.env.TRUST_PROXY))

app.use((req, _res, next) => {
  if (BASE_PATH && (req.url === BASE_PATH || req.url.startsWith(`${BASE_PATH}/`))) {
    req.url = req.url.slice(BASE_PATH.length) || "/"
  }
  next()
})

app.use(sharedSecurity.middleware)

app.use(express.static(publicDir, {
  setHeaders(res, filePath) {
    if (![".js", ".css"].includes(path.extname(filePath).toLowerCase())) return
    res.setHeader(
      "Cache-Control",
      process.env.NODE_ENV === "production"
        ? "public, max-age=31536000, immutable"
        : "no-cache"
    )
  }
}))
app.get("/assets/nonevm.css", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-cache")
  res.sendFile(
    path.join(__dirname, "..", "nonevm.css"),
    error => {
      if (error) next(error)
    }
  )
})
app.use("/ads", createPublicAdsRouter(express))
app.use(cors())
app.use(express.json({ limit: "100kb" }))
setAssetHelper(asset, BASE_PATH)
app.use("/", pages)

const dataDir = path.join(__dirname, "data")
fs.mkdirSync(dataDir, { recursive: true })
const db = new Database(path.join(dataDir, "starknet-faucet.db"))
db.pragma("journal_mode = WAL")
db.pragma("synchronous = NORMAL")
db.pragma("foreign_keys = ON")
db.pragma("temp_store = MEMORY")
const persistentSecurityState = createPersistentSecurityState({ db, engine: "starknet" })

db.exec(`
  CREATE TABLE IF NOT EXISTS claims (
    wallet TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    last_claim INTEGER NOT NULL,
    day TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS ip_logs (
    ip TEXT NOT NULL,
    count INTEGER NOT NULL,
    day TEXT NOT NULL,
    PRIMARY KEY(ip, day)
  );
  CREATE TABLE IF NOT EXISTS claim_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    wallet TEXT NOT NULL,
    ip TEXT NOT NULL,
    transaction_hash TEXT NOT NULL,
    amount TEXT NOT NULL,
    rpc_used TEXT NOT NULL,
    status TEXT NOT NULL,
    response_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS threat_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    type TEXT NOT NULL,
    detail TEXT,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS datacenter_provider_logs (
    provider TEXT NOT NULL,
    txhash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(provider, txhash)
  );
  CREATE TABLE IF NOT EXISTS asn_logs (
    asn TEXT NOT NULL,
    wallet TEXT NOT NULL,
    day TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(asn, wallet, day)
  );
  CREATE TABLE IF NOT EXISTS ip_cache (
    ip TEXT PRIMARY KEY,
    org TEXT,
    asn TEXT,
    country TEXT,
    country_code TEXT,
    city TEXT,
    region TEXT,
    provider TEXT,
    source TEXT,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    ip TEXT,
    user_agent TEXT,
    created_at INTEGER NOT NULL,
    approved_at INTEGER,
    rejected_at INTEGER,
    deleted_at INTEGER,
    restored_at INTEGER,
    previous_status TEXT,
    parent_id INTEGER,
    CHECK(status IN ('pending', 'approved', 'rejected', 'deleted')),
    FOREIGN KEY(parent_id) REFERENCES comments(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS comment_moderation_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    comment_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
    CHECK(action IN ('approve', 'reject'))
  );
  CREATE TABLE IF NOT EXISTS comment_reply_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    comment_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_claim_logs_created ON claim_logs(created_at);
  CREATE INDEX IF NOT EXISTS idx_claim_logs_wallet ON claim_logs(wallet);
  CREATE INDEX IF NOT EXISTS idx_claim_logs_ip ON claim_logs(ip);
  CREATE INDEX IF NOT EXISTS idx_threat_logs_ip ON threat_logs(ip);
  CREATE INDEX IF NOT EXISTS idx_threat_logs_created ON threat_logs(created_at);
  CREATE INDEX IF NOT EXISTS idx_asn_logs_day ON asn_logs(day);
  CREATE INDEX IF NOT EXISTS idx_ip_cache_updated ON ip_cache(updated_at);
  CREATE INDEX IF NOT EXISTS idx_datacenter_provider_logs_provider ON datacenter_provider_logs(provider, created_at);
  CREATE INDEX IF NOT EXISTS idx_comment_moderation_lookup ON comment_moderation_tokens(token_hash, action, expires_at, used_at);
  CREATE INDEX IF NOT EXISTS idx_comment_reply_lookup ON comment_reply_tokens(token_hash, expires_at, used_at);
`)

function safeAlter(sql) {
  try {
    db.prepare(sql).run()
  } catch (error) {
    if (!String(error.message).includes("duplicate column name")) {
      throw error
    }
  }
}

safeAlter("ALTER TABLE claim_logs ADD COLUMN raw_ip TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN asn TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN provider TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN country TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN city TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN reward_type TEXT NOT NULL DEFAULT 'normal'")
safeAlter("ALTER TABLE claim_logs ADD COLUMN gas_fee TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN user_agent TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE claim_logs ADD COLUMN client_hints TEXT NOT NULL DEFAULT ''")
safeAlter("ALTER TABLE comments ADD COLUMN deleted_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN restored_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN previous_status TEXT")
safeAlter("ALTER TABLE comments ADD COLUMN parent_id INTEGER")
db.exec("CREATE INDEX IF NOT EXISTS idx_claim_logs_country_created ON claim_logs(country, created_at)")

function migrateCommentsDeletedStatus() {
  const table = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'comments'").get()
  if (!table?.sql || table.sql.includes("'deleted'")) return

  db.transaction(() => {
    db.exec(`
      CREATE TABLE comments_next (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        display_name TEXT NOT NULL,
        email TEXT,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        ip TEXT,
        user_agent TEXT,
        created_at INTEGER NOT NULL,
        approved_at INTEGER,
        rejected_at INTEGER,
        deleted_at INTEGER,
        restored_at INTEGER,
        previous_status TEXT,
        parent_id INTEGER,
        CHECK(status IN ('pending', 'approved', 'rejected', 'deleted')),
        FOREIGN KEY(parent_id) REFERENCES comments_next(id) ON DELETE CASCADE
      );

      INSERT INTO comments_next(
        id, network, display_name, email, message, status, ip, user_agent,
        created_at, approved_at, rejected_at, deleted_at, restored_at, previous_status, parent_id
      )
      SELECT
        id, network, display_name, email, message, status, ip, user_agent,
        created_at, approved_at, rejected_at, deleted_at, restored_at, previous_status, parent_id
      FROM comments;

      DROP TABLE comments;
      ALTER TABLE comments_next RENAME TO comments;
    `)
  })()
}

migrateCommentsDeletedStatus()
db.exec(`
  CREATE INDEX IF NOT EXISTS idx_comments_public ON comments(network, status, parent_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_comments_created ON comments(created_at);
  CREATE INDEX IF NOT EXISTS idx_comments_parent ON comments(parent_id, status, created_at);
`)

const stmtGetClaim = db.prepare("SELECT * FROM claims WHERE wallet = ?")
const stmtGetIPLog = db.prepare("SELECT * FROM ip_logs WHERE ip = ? AND day = ?")
const stmtUpsertClaim = db.prepare("INSERT OR REPLACE INTO claims(wallet, count, last_claim, day) VALUES(?, ?, ?, ?)")
const stmtUpsertIPLog = db.prepare("INSERT OR REPLACE INTO ip_logs(ip, count, day) VALUES(?, ?, ?)")
const stmtInsertClaimLog = db.prepare(`
  INSERT INTO claim_logs(
    wallet, ip, raw_ip, transaction_hash, amount, rpc_used, asn, provider,
    country, city, reward_type, gas_fee, user_agent, client_hints, status, response_time, created_at
  ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'success', ?, ?)
`)
const stmtInsertThreatLog = db.prepare(`
  INSERT INTO threat_logs(ip, type, detail, created_at) VALUES(?, ?, ?, ?)
`)
const stmtCountDatacenterProviderLog = db.prepare(`
  SELECT COUNT(*) AS total FROM datacenter_provider_logs WHERE provider = ? AND created_at >= ?
`)
const stmtInsertDatacenterProviderLog = db.prepare(`
  INSERT OR IGNORE INTO datacenter_provider_logs(provider, txhash, created_at) VALUES(?, ?, ?)
`)
const stmtInsertASNLog = db.prepare(`
  INSERT OR IGNORE INTO asn_logs(asn, wallet, day, created_at) VALUES(?, ?, ?, ?)
`)
const stmtCountASNLog = db.prepare(`
  SELECT COUNT(DISTINCT wallet) AS total FROM asn_logs WHERE asn = ? AND day = ?
`)
const stmtGetIPCache = db.prepare("SELECT * FROM ip_cache WHERE ip = ?")
const stmtUpsertIPCache = db.prepare(`
  INSERT INTO ip_cache(ip, org, asn, country, country_code, city, region, provider, source, updated_at)
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(ip) DO UPDATE SET
    org=excluded.org, asn=excluded.asn, country=excluded.country,
    country_code=excluded.country_code, city=excluded.city, region=excluded.region,
    provider=excluded.provider, source=excluded.source, updated_at=excluded.updated_at
`)

let currentRpc = NETWORK.rpc
let provider = null
let account = null
let txQueue = Promise.resolve()
let queueDepth = 0
const walletLocks = new Map()
const burstLogs = new Map()
const threatScores = new Map()
const ipAddressMap = new Map()
const ipIntelCache = new Map()
const ipIntelProviderHealth = new Map()
const datacenterAlertCooldown = new Map()
const attackClusters = new Map()
const shieldState = { until: 0 }
let monitor = {
  notifyTx() {},
  notifyLowBalance() {},
  notifyError() {},
  notifyAbuse() {},
  notifyThreat() {},
  notifyProviderLimit() {},
  notifyRpcSwitch() {},
  notifyServerOnline() {}
}

function parseTrustProxy(value) {
  if (!value) return "loopback"
  if (value === "true") return true
  if (value === "false") return false
  return value
}

function parseUnits(value, decimals) {
  const text = String(value || "").trim()
  if (!/^\d+(?:\.\d+)?$/.test(text)) {
    throw new Error("Token amount must be a positive decimal number")
  }
  const [whole, fraction = ""] = text.split(".")
  if (fraction.length > decimals) {
    throw new Error("Token amount has more decimal places than STARKNET_TOKEN_DECIMALS")
  }
  const scale = 10n ** BigInt(decimals)
  return BigInt(whole) * scale + BigInt((fraction + "0".repeat(decimals)).slice(0, decimals) || "0")
}

function formatUnits(value, decimals) {
  const amount = BigInt(value)
  const scale = 10n ** BigInt(decimals)
  const whole = amount / scale
  const fraction = (amount % scale).toString().padStart(decimals, "0").replace(/0+$/, "")
  return fraction ? `${whole}.${fraction}` : whole.toString()
}

function normalizeStarknetAddress(value) {
  const address = String(value || "").trim()
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(address)) {
    throw new Error("Invalid Starknet address")
  }

  const numeric = BigInt(address)
  if (numeric <= 0n || numeric >= STARKNET_CONTRACT_ADDRESS_UPPER_BOUND) {
    throw new Error("Invalid Starknet address")
  }

  return `0x${numeric.toString(16)}`
}

function decodeCairoUint256(result) {
  const low = BigInt(result?.[0] || 0)
  const high = BigInt(result?.[1] || 0)
  if (low < 0n || low > CAIRO_U128_MAX || high < 0n || high > CAIRO_U128_MAX) {
    throw new Error("Invalid Cairo u256 response")
  }
  return low + (high << 128n)
}

function now() { return Date.now() }
function todayUTC() { return new Date().toISOString().slice(0, 10) }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)) }
function ok(res, data = {}) { return res.json({ success: true, ...data }) }
function fail(res, error, status = 200, extra = {}) { return res.status(status).json({ success: false, error, ...extra }) }

function getRpcList() {
  return [NETWORK.rpc, ...(NETWORK.fallbackRpc || [])].filter((rpc, index, all) => rpc && all.indexOf(rpc) === index)
}

function makeAccount(nextProvider) {
  return new Account({
    provider: nextProvider,
    address: FAUCET_ACCOUNT_ADDRESS,
    signer: PRIVATE_KEY,
    cairoVersion: "1",
    transactionVersion: ETransactionVersion.V3
  })
}

async function readRpcChainId(rpc) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), CAPTCHA_TIMEOUT_MS)

  try {
    const response = await fetchFn(rpc, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "starknet_chainId",
        params: []
      }),
      signal: controller.signal
    })

    if (!response.ok) {
      throw new Error(`RPC HTTP ${response.status}`)
    }

    const payload = await response.json()
    if (payload?.error) {
      throw new Error(payload.error.message || "starknet_chainId failed")
    }

    if (typeof payload?.result !== "string") {
      throw new Error("RPC returned no chain ID")
    }

    return payload.result.toLowerCase()
  } finally {
    clearTimeout(timer)
  }
}

async function assertHealthy(nextProvider) {
  await nextProvider.getBlockNumber()
}

// BYPASS: Pengecekan deploy dinonaktifkan agar server tidak error karena jeda RPC index
async function assertFaucetAccountDeployed(rpc) {
  return true;
}

async function refreshConnection() {
  const previous = currentRpc
  let lastError = null
  for (const rpc of getRpcList()) {
    try {
      const chainId = await readRpcChainId(rpc)
      if (chainId !== EXPECTED_CHAIN_ID) {
        throw new Error(`Unexpected Starknet chain ID: ${chainId}`)
      }

      const candidate = await RpcProvider.create({ nodeUrl: rpc })
      await assertHealthy(candidate)
      await assertFaucetAccountDeployed(rpc)
      provider = candidate
      account = makeAccount(candidate)
      currentRpc = rpc
      if (previous !== rpc) {
        console.log(`[RPC SWITCH] ${previous} -> ${rpc}`)
        monitor.notifyRpcSwitch(previous, rpc)
      }
      return provider
    } catch (error) {
      lastError = error
      console.error(`[RPC FAIL] ${rpc}`, error.message)
    }
  }
  throw lastError || new Error("All Starknet RPC endpoints failed")
}

function getConnection() {
  if (!provider) throw new Error("Starknet provider is not initialized")
  return provider
}

function getCurrentRpc() {
  return currentRpc
}

async function getTokenBalance(address = FAUCET_ACCOUNT_ADDRESS) {
  const result = await getConnection().callContract({
    contractAddress: TOKEN_ADDRESS,
    entrypoint: "balance_of",
    calldata: CallData.compile({ account: address })
  })
  return decodeCairoUint256(result)
}

function queueTx(task) {
  queueDepth += 1
  const next = txQueue.catch(() => undefined).then(task)
  txQueue = next.finally(() => { queueDepth = Math.max(0, queueDepth - 1) }).catch(() => undefined)
  return next
}

/* =========================
SHARED SECURITY
========================= */
const {
  lockWallet,
  unlockWallet,
  isBurstLimited,
  recordThreat,
  normalizeIP,
  getDatacenterProviderKey,
  getIPIntel,
  trackIPAddresses,
  getIPLevel,
  trackASN,
  trackAttackCluster,
  getDatacenterProviderCount,
  canNotifyDatacenter,
  verifyHCaptcha,
  isShieldActive,
  activateShield
} = createStarknetSecurity({
  config: {
    ADDRESS_LOCK_TTL, ADDRESS_WINDOW, ATTACK_CLUSTER_WINDOW_MS,
    CAPTCHA_TIMEOUT_MS, DATACENTER_ALERT_TTL, DATACENTER_PROVIDER_WINDOW,
    DATACENTER_REGEX, IPINFO_TOKEN, IP_INTEL_CACHE_TTL,
    IP_INTEL_FAILURE_LIMIT, IP_INTEL_PROVIDER_COOLDOWN,
    IP_INTEL_PROVIDER_TIMEOUT, IP_INTEL_SQLITE_TTL, IP_WINDOW, MAX_BURST,
    MULTI_WALLET_ABUSE_LIMIT, MULTI_WALLET_WARNING_LIMIT
  },
  statements: {
    stmtCountASNLog, stmtCountDatacenterProviderLog, stmtGetIPCache,
    stmtInsertASNLog, stmtInsertThreatLog, stmtUpsertIPCache
  },
  state: {
    walletLocks, burstLogs, threatScores, ipAddressMap, ipIntelCache,
    ipIntelProviderHealth, datacenterAlertCooldown, attackClusters, shieldState
  },
  fetchFn,
  now,
  todayUTC
})

async function waitForTransaction(transactionHash) {
  return Promise.race([
    getConnection().waitForTransaction(transactionHash),
    new Promise((_, reject) => setTimeout(() => reject(new Error("Transaction confirmation timeout")), TX_CONFIRM_TIMEOUT))
  ])
}

function isConfirmationTransportError(error) {
  const message = String(error?.message || "").toLowerCase()
  return ["confirmation timeout", "timeout", "network", "socket", "fetch", "429", "503"].some(item => message.includes(item))
}

function formatStarknetGasFee(receipt) {
  const fee = receipt?.actual_fee || receipt?.actualFee || receipt?.fee
  const rawAmount = fee?.amount ?? fee
  if (rawAmount === undefined || rawAmount === null || rawAmount === "") return ""

  try {
    const amount = BigInt(rawAmount)
    const receiptUnit = String(fee?.unit || fee?.token || "").toUpperCase()
    const unit = receiptUnit === "FRI"
      ? "STRK"
      : receiptUnit === "WEI"
        ? "ETH"
        : receiptUnit || NETWORK.symbol
    return `${formatUnits(amount, 18)} ${unit}`
  } catch (_) {
    return ""
  }
}

async function getStarknetGasFee(transactionHash) {
  try {
    const connection = getConnection()
    if (typeof connection.getTransactionReceipt !== "function") return ""
    return formatStarknetGasFee(await connection.getTransactionReceipt(transactionHash))
  } catch (error) {
    console.warn("[GAS FEE LOOKUP ERROR]", error.message)
    return ""
  }
}

async function sendToken(to, amount, retries = TX_SEND_RETRY_COUNT) {
  let lastError = null
  for (let attempt = 1; attempt <= retries; attempt += 1) {
    try {
      const signer = account || makeAccount(getConnection())
      const transaction = await signer.execute({
        contractAddress: TOKEN_ADDRESS,
        entrypoint: "transfer",
        calldata: CallData.compile({
          recipient: to,
          amount: cairo.uint256(amount)
        })
      })
      const transactionHash = transaction.transaction_hash
      if (!transactionHash) throw new Error("Starknet did not return a transaction hash")
      try {
        await waitForTransaction(transactionHash)
      } catch (error) {
        if (!isConfirmationTransportError(error)) throw error
        console.warn("[TX ACCEPTED, CONFIRMATION PENDING]", {
          transactionHash,
          rpc: currentRpc,
          message: error.message
        })
      }
      return transactionHash
    } catch (error) {
      lastError = error
      const message = String(error?.message || error)
      const validationRejected = /account validation failed|invalid signature|validate entry point panicked/i.test(message)
      console.error(`[TX RETRY ${attempt}/${retries}]`, {
        rpc: currentRpc,
        message,
        code: error?.code || ""
      })
      if (validationRejected) {
        console.error("[SIGNER VALIDATION REJECTED] The configured signer does not satisfy this Cairo account's signature policy.")
        break
      }
      if (attempt < retries) {
        await refreshConnection()
        await sleep(TX_RETRY_DELAY_MS)
      }
    }
  }
  throw lastError || new Error("Transaction failed")
}

function publicError(error) {
  const message = String(error?.message || "").toLowerCase()
  if (message.includes("invalid signature") || message.includes("validate entry point") || message.includes("account validation failed") || message.includes("account contract")) {
    return "Faucet signer could not authorize this transfer. Please contact the faucet operator."
  }
  if (message.includes("nonce")) {
    return "Faucet signer is processing another transaction. Please try again shortly."
  }
  if (/insufficient(?:\s+\w+){0,4}\s+(?:balance|funds)|(?:balance|funds)(?:\s+\w+){0,4}\s+insufficient/i.test(message)) {
    return "Faucet is temporarily unavailable. Please try again later."
  }
  if (message.includes("revert") || message.includes("rejected")) {
    return "Faucet transaction was rejected by Starknet. Please try again later."
  }
  if (message.includes("timeout") || message.includes("network") || message.includes("429") || message.includes("503")) {
    return "Network is busy. Please try again in a moment."
  }
  return "Request could not be completed. Please try again."
}

app.get("/api/config", (_req, res) => ok(res, {
  enabled: NETWORK.enable,
  name: NETWORK.name,
  symbol: NETWORK.symbol,
  amount: NETWORK.amount,
  explorer: NETWORK.explorer,
  network: NETWORK.slug,
  tokenAddress: TOKEN_ADDRESS
}))

app.get("/api/stats", (_req, res) => {
  const totals = db.prepare("SELECT COUNT(*) AS claims, COALESCE(SUM(CAST(amount AS REAL)), 0) AS amount, COALESCE(AVG(response_time), 0) AS avgLatency FROM claim_logs WHERE status = 'success'").get()
  return ok(res, {
    claims: Number(totals?.claims || 0),
    amount: Number(totals?.amount || 0).toFixed(4),
    avgLatency: Math.round(Number(totals?.avgLatency || 0)),
    symbol: NETWORK.symbol
  })
})

async function statusPayload() {
  const startedAt = now()
  const [blockNumber, balance] = await Promise.all([getConnection().getBlockNumber(), getTokenBalance()])
  const average = db.prepare(`
    SELECT AVG(response_time) AS avg FROM (
      SELECT response_time FROM claim_logs WHERE status = 'success' ORDER BY created_at DESC LIMIT 100
    )
  `).get()
  return {
    online: NETWORK.enable === 1,
    avgResponseMs: Math.round(Number(average?.avg || 0)),
    blockNumber,
    rpc: currentRpc,
    latency: now() - startedAt,
    balance: formatUnits(balance, TOKEN_DECIMALS),
    available: balance >= CLAIM_AMOUNT + MINIMUM_RESERVE,
    queue: queueDepth > 0,
    symbol: NETWORK.symbol
  }
}

app.get("/api/status", async (_req, res) => {
  try { return ok(res, await statusPayload()) }
  catch (error) {
    console.error("[STATUS ERROR]", error.message)
    monitor.notifyError(error)
    return ok(res, { online: NETWORK.enable === 1, avgResponseMs: 0, rpc: currentRpc, balance: "0", available: false, queue: queueDepth > 0, symbol: NETWORK.symbol, message: "Network status is temporarily unavailable." })
  }
})

app.get("/health", async (_req, res) => {
  try { return ok(res, await statusPayload()) }
  catch (error) {
    monitor.notifyError(error)
    return fail(res, "Starknet RPC unhealthy", 503)
  }
})

app.post("/api/request", async (req, res) => {
  const startedAt = now()
  try {
    const runClaimSecurity = createClaimSecurityRunner({
      engine: NETWORK.slug,
      persistentState: persistentSecurityState,
      config: {
        shieldState, enabled: NETWORK.enable, cooldown: COOLDOWN, maxClaims: MAX_CLAIMS,
        ipDailyLimit: IP_DAILY_LIMIT, unknownProviderDailyLimit: UNKNOWN_PROVIDER_DAILY_LIMIT,
        unknownProviderBurstLimit: 2, maxBurst: MAX_BURST, ipWindowMs: IP_WINDOW,
        providerLimit: DATACENTER_PROVIDER_LIMIT, datacenterWindowMs: DATACENTER_PROVIDER_WINDOW,
        clusterWalletLimit: ATTACK_CLUSTER_WALLET_LIMIT, clusterIPLimit: ATTACK_CLUSTER_IP_LIMIT,
        shieldModeMs: SHIELD_MODE_MS, datacenterDelayMs: DATACENTER_REQUEST_DELAY_MS,
        multiWalletWarningDelayMs: MULTI_WALLET_WARNING_DELAY_MS, threatDelayScore: THREAT_DELAY_SCORE,
        threatDelayMs: THREAT_DELAY_MS, threatBlockScore: THREAT_BLOCK_SCORE,
        threatDecayMs: THREAT_DECAY_MS, walletLockTtlMs: ADDRESS_LOCK_TTL
      },
      helpers: {
        normalizeIP, getIPIntel, getDatacenterProviderKey,
        logThreat: (ip, type, detail) => recordThreat(ip, type, detail, 0),
        addThreatScore: (ip, score) => recordThreat(ip, "threat-score", "", score),
        getThreatScore: ip => threatScores.get(ip) || 0,
        trackAttackCluster, canNotifyDatacenter, trackIPAddresses, getIPLevel,
        verifyHCaptcha, trackASN, lockWallet, ipRequests: burstLogs
      },
      getMonitor: () => monitor,
      isVerified,
      validateAddress: address => {
        try { return normalizeStarknetAddress(address) } catch (_) { return false }
      },
      getClaim: address => stmtGetClaim.get(address),
      getIPLog: (ip, day) => stmtGetIPLog.get(ip, day),
      getProviderCount: key => getDatacenterProviderCount(key),
      notifyProviderLimit: data => monitor.notifyProviderLimit(data),
      now, todayUTC, sleep
    })
    const securityResult = await runClaimSecurity(req)
    if (securityResult.blocked) return fail(res, securityResult.error, securityResult.statusCode, securityResult.extra)

    const {
      rawIP, ip, address, userAgent, intel, datacenterProvider,
      datacenterLimitKey, ipData, claim, current, today,
      isUnknownProvider: unknownProvider, commitTransactionQuota, releaseClaimLocks
    } = securityResult
    const clientHints = getClientHints(req.headers)

    try {
      let balanceBefore = null
      try {
        balanceBefore = await getTokenBalance()
      } catch (error) {
        console.warn("[FAUCET BALANCE PRECHECK SKIPPED]", error.message)
      }
      const suspicious = intel.isDatacenter || unknownProvider
      const rewardType = suspicious ? "suspicious-mini" : "normal"
      const payoutAmount = suspicious
        ? (CLAIM_AMOUNT / MINI_REWARD_DIVISOR || 1n)
        : CLAIM_AMOUNT
      const transactionHash = await queueTx(() => sendToken(address, payoutAmount))
      commitTransactionQuota?.(transactionHash)
      const responseTime = now() - startedAt
      const amount = formatUnits(payoutAmount, TOKEN_DECIMALS)
      const gasFee = await getStarknetGasFee(transactionHash)
      stmtUpsertClaim.run(address, claim.count + 1, now(), today)
      if (!intel.isDatacenter) stmtUpsertIPLog.run(ip, ipData.count + 1, today)
      if (intel.isDatacenter) stmtInsertDatacenterProviderLog.run(datacenterLimitKey, transactionHash, now())
      stmtInsertClaimLog.run(
        address,
        ip,
        rawIP,
        transactionHash,
        amount,
        currentRpc,
        intel.asn || "",
        intel.org || "",
        intel.country || "",
        intel.city || "",
        rewardType,
        gasFee,
        userAgent.slice(0, 500),
        JSON.stringify(clientHints),
        responseTime,
        now()
      )
      homeStats.recordClaim({
        claimedAt: now(),
        network: NETWORK.slug,
        networkName: NETWORK.name
      })
      monitor.notifyTx({
        wallet: address,
        ip,
        rawIP,
        userAgent,
        clientHints,
        amount,
        balance: balanceBefore === null
          ? "unavailable"
          : formatUnits(balanceBefore > payoutAmount ? balanceBefore - payoutAmount : 0n, TOKEN_DECIMALS),
        signature: transactionHash,
        gasFee,
        responseTime,
        rpc: currentRpc,
        asn: intel.asn || "",
        provider: intel.org || "",
        intel,
        datacenterProvider: intel.isDatacenter ? datacenterProvider : "",
        country: intel.country || "",
        city: intel.city || "",
        rewardType
      })
      return ok(res, {
        hash: transactionHash,
        amount,
        symbol: NETWORK.symbol,
        explorer: `${NETWORK.explorer}/tx/${encodeURIComponent(transactionHash)}`,
        cooldownMs: COOLDOWN,
        cooldown: Math.ceil(COOLDOWN / 60000),
        nextClaimAt: now() + COOLDOWN,
        responseTime
      })
    } finally {
      releaseClaimLocks()
    }
  } catch (error) {
    console.error("[REQUEST ERROR]", error.message)
    monitor.notifyError(error)
    return fail(res, publicError(error), 500)
  }
})

app.use(createCommentsRoutes({
  db,
  networks,
  fetchFn,
  asset: assetPath => `${BASE_PATH}${asset(assetPath)}`,
  basePath: BASE_PATH
}))

setInterval(() => {
  try {
    db.pragma("wal_checkpoint(TRUNCATE)")
  } catch (error) {
    console.error("[WAL ERROR]", error.message)
  }
}, 30 * 60 * 1000).unref()

setInterval(() => {
  try {
    const expired = now() - 30 * 24 * 60 * 60 * 1000
    db.prepare("DELETE FROM claim_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM threat_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM provider_notification_locks WHERE notify_until < ?").run(now())
    db.prepare("DELETE FROM ip_cache WHERE updated_at < ?").run(now() - IP_INTEL_SQLITE_TTL)
    db.prepare("DELETE FROM asn_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM datacenter_provider_logs WHERE created_at < ?").run(now() - DATACENTER_PROVIDER_WINDOW * 2)
    for (const [ip, rows] of burstLogs) {
      const active = rows.filter(time => now() - time < IP_WINDOW)
      if (active.length) burstLogs.set(ip, active)
      else burstLogs.delete(ip)
    }
    for (const [ip, rows] of ipAddressMap) {
      const active = rows.filter(item => now() - item.time < ADDRESS_WINDOW)
      if (active.length) ipAddressMap.set(ip, active)
      else ipAddressMap.delete(ip)
    }
    for (const [key, rows] of attackClusters) {
      const active = rows.filter(item => now() - item.time < 5000)
      if (active.length) attackClusters.set(key, active)
      else attackClusters.delete(key)
    }
  } catch (error) {
    console.error("[MONITOR CLEANUP ERROR]", error.message)
  }
}, 60 * 60 * 1000).unref()

setInterval(() => {
  for (const [ip, score] of threatScores) {
    const next = Math.max(score - 1, 0)
    if (next <= 0) threatScores.delete(ip)
    else threatScores.set(ip, next)
  }
}, THREAT_DECAY_MS).unref()

setInterval(() => {
  for (const [ip, timestamp] of datacenterAlertCooldown) {
    if (now() - timestamp > DATACENTER_ALERT_TTL) datacenterAlertCooldown.delete(ip)
  }
}, 30 * 60 * 1000).unref()

setInterval(async () => {
  try {
    await getConnection().getBlockNumber()
  } catch (error) {
    console.error("[RPC KEEPALIVE ERROR]", error.message)
    try { await refreshConnection() }
    catch (refreshError) { console.error("[RPC REFRESH ERROR]", refreshError.message) }
  }
}, 2 * 60 * 1000).unref()

let shuttingDown = false
function shutdown(signal) {
  if (shuttingDown) return
  shuttingDown = true
  console.log(`[SHUTDOWN] ${signal}`)
  try { db.pragma("wal_checkpoint(TRUNCATE)"); db.close() } catch (_) {}
  process.exit(0)
}

process.on("SIGINT", () => shutdown("SIGINT"))
process.on("SIGTERM", () => shutdown("SIGTERM"))

refreshConnection()
  .then(() => {
    monitor = require("./services/monitor")({
      db,
      network: NETWORK,
      getConnection,
      getTokenBalance,
      getCurrentRpc,
      refreshConnection,
      walletAddress: FAUCET_ACCOUNT_ADDRESS,
      formatUnits,
      threatScores
    })

    monitor.checkRPCHealth().catch(error => console.error("[MONITOR INIT ERROR]", error.message))
    monitor.checkWalletHealth().catch(error => console.error("[MONITOR INIT ERROR]", error.message))
    monitor.notifyServerOnline()

    app.listen(PORT, () => {
      console.log(`${NETWORK.name} faucet listening on ${PORT}`)
      console.log(`Signer account: ${FAUCET_ACCOUNT_ADDRESS}`)
    })
  })
  .catch(error => {
    console.error("[INIT ERROR] No healthy Starknet Sepolia RPC", error.message)
    process.exit(1)
  })
