require("dotenv").config()

/* =========================
CORE IMPORT
========================= */
const fs = require("fs")
const path = require("path")
const net = require("net")

/* =========================
SERVER IMPORT
========================= */
const express = require("express")
const { createPublicAdsRouter } = require("../../ads/public")
const cors = require("cors")
const {
  createSecurityService,
  createEngineSecurity,
  createClaimSecurityRunner,
  createPersistentSecurityState
} = require("../security")
const { createAssetHelper } = require("./services/assetVersion")

/* =========================
FETCH COMPATIBILITY
========================= */
const fetchFn =
  global.fetch ||
  ((...args) =>
    import("node-fetch").then(({ default: fetch }) => fetch(...args)))

/* =========================
AVALANCHE P-CHAIN IMPORT
========================= */
const { Avalanche, BN, BinTools } = require("avalanche")
const {
  BaseTx,
  SECPTransferInput,
  SECPTransferOutput,
  TransferableInput,
  TransferableOutput,
  UnsignedTx
} = require("avalanche/dist/apis/platformvm")

// Native P-Chain transfer type introduced by ACP-23. avalanche@3.16.0 still
// serializes its legacy BaseTx as type 0, which current Fuji rejects.
const PCHAIN_NATIVE_BASE_TX_TYPE_ID = 0x22

/* =========================
DATABASE IMPORT
========================= */
const Database = require("better-sqlite3")
const { createHomeStats } = require("../../home/services/sharedStats")
const { getClientHints, setClientHintsHeaders } = require("../../home/services/device")

/* =========================
CONFIG IMPORT
========================= */
const networks = require("./config/network")
const NETWORK = networks.avalanchePChain
const DATACENTER_REGEX = require("../../home/services/regex")

/* =========================
ROUTE IMPORT
========================= */
const { router: pages, isVerified, setAssetHelper } = require("./routes/pages")
const { createCommentsRoutes } = require("./routes/commentsRoutes")

/* =========================
APP
========================= */
const app = express()
app.use((req, res, next) => { setClientHintsHeaders(res); next() })
const publicDir = path.join(__dirname, "public")
const asset = createAssetHelper({ publicDir })
const homeStats = createHomeStats({
  Database,
  dataDir: path.join(__dirname, "..", "..", "home", "data")
})
const BASE_PATH = String(NETWORK.publicPath || "").replace(/\/+$/, "")
const sharedSecurity = createSecurityService({
  engine: "avax",
  basePath: BASE_PATH,
  fetchFn
})

/* =========================
TRUST PROXY
========================= */
function parseTrustProxy(value) {
  if (!value) return "loopback"
  if (value === "true") return true
  if (value === "false") return false
  return value
}

app.set("trust proxy", parseTrustProxy(process.env.TRUST_PROXY))

// Keep the legacy root URL working while also accepting the canonical
// faucet.zalalena.com/avax/* path without a second Node process.
app.use((req, _res, next) => {
  if (BASE_PATH && (req.url === BASE_PATH || req.url.startsWith(`${BASE_PATH}/`))) {
    req.url = req.url.slice(BASE_PATH.length) || "/"
  }
  next()
})

/* =========================
STATIC
========================= */
app.use(sharedSecurity.middleware)

app.use(express.static(publicDir, {
  setHeaders(res, filePath) {
    const extension = path.extname(filePath).toLowerCase()

    if (![".js", ".css"].includes(extension)) {
      return
    }

    if (process.env.NODE_ENV === "production") {
      res.setHeader("Cache-Control", "public, max-age=31536000, immutable")
    } else {
      res.setHeader("Cache-Control", "no-cache")
    }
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

/* =========================
MIDDLEWARE
========================= */
app.use(cors())
app.use(express.json({ limit: "100kb" }))

/* =========================
PAGE ROUTES
========================= */
setAssetHelper(asset, BASE_PATH)
app.use("/", pages)

/* =========================
ENV CHECK
========================= */
const REQUIRED_ENV = [
  "TURNSTILE_SECRET",
  "HCAPTCHA_SITEKEY",
  "HCAPTCHA_SECRET_KEY",
  "VERIFY_SECRET"
]

for (const key of REQUIRED_ENV) {
  if (!process.env[key]) {
    console.error(`[INIT ERROR] ${key} missing`)
    process.exit(1)
  }
}

if (!process.env.AVAX_PCHAIN_PRIVATE_KEY) {
  console.error("[INIT ERROR] AVAX_PCHAIN_PRIVATE_KEY missing")
  process.exit(1)
}

/* =========================
CONFIG
========================= */
const PORT = Number(process.env.PORT || 3022)
const CLAIM_AMOUNT = String(NETWORK.amount)
const CLAIM_NANO = parseTokenAmountToNano(CLAIM_AMOUNT)
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const MINIMUM_RESERVE = Number(process.env.MINIMUM_RESERVE || 0.1)
const MINIMUM_RESERVE_NANO = parseTokenAmountToNano(String(MINIMUM_RESERVE))
const MAX_BURST = Number(process.env.MAX_BURST || 3)
const IP_WINDOW = Number(process.env.IP_WINDOW_MS || 30 * 1000)
const ADDRESS_WINDOW = Number(process.env.ADDRESS_WINDOW_MS || 24 * 60 * 60 * 1000)
const ADDRESS_LOCK_TTL = Number(process.env.ADDRESS_LOCK_TTL_MS || 2 * 60 * 1000)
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
const UNKNOWN_PROVIDER_BURST_LIMIT = Number(
  process.env.UNKNOWN_PROVIDER_BURST_LIMIT || 2
)
const UNKNOWN_PROVIDER_DAILY_LIMIT = Number(
  process.env.UNKNOWN_PROVIDER_DAILY_LIMIT || 1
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
const MINI_REWARD_DIVISOR = BigInt(process.env.MINI_REWARD_DIVISOR || 100)
const TX_CONFIRM_TIMEOUT = Number(
  process.env.TX_CONFIRM_TIMEOUT_MS ||
  process.env.TX_CONFIRMATION_TIMEOUT_MS ||
  60000
)
const IP_INTEL_CACHE_TTL = Number(
  process.env.IP_INTEL_CACHE_TTL_MS || 2 * 60 * 60 * 1000
)
const IP_INTEL_SQLITE_TTL = Number(
  process.env.IP_INTEL_SQLITE_TTL_MS || 7 * 24 * 60 * 60 * 1000
)
const IP_INTEL_PROVIDER_TIMEOUT = Math.min(
  Number(process.env.IP_INTEL_PROVIDER_TIMEOUT_MS || 4000),
  4000
)
const IP_INTEL_FAILURE_LIMIT = Number(
  process.env.IP_INTEL_FAILURE_LIMIT || 5
)
const IP_INTEL_PROVIDER_COOLDOWN = Number(
  process.env.IP_INTEL_PROVIDER_COOLDOWN_MS || 10 * 60 * 1000
)
const IPINFO_TOKEN =
  String(process.env.IPINFO_TOKEN || "").trim()
const DATACENTER_ALERT_TTL = Number(process.env.DATACENTER_ALERT_TTL_MS || 60 * 60 * 1000)
const THREAT_DECAY_MS = Number(process.env.THREAT_DECAY_MS || 30 * 60 * 1000)
const DATACENTER_PROVIDER_WINDOW = Number(
  process.env.DATACENTER_PROVIDER_WINDOW_MS || 24 * 60 * 60 * 1000
)

/* =========================
RUNTIME STATE
========================= */
const ipRequests = new Map()
const ipAddressMap = new Map()
const ipIntelCache = new Map()
const ipIntelProviderHealth = new Map()
const datacenterAlertCooldown = new Map()
const walletLocks = new Map()
const rpcHealth = new Map()
const threatScores = new Map()
const attackClusters = new Map()
let txQueue = Promise.resolve()
let queueActive = false
let queueSize = 0
const shieldState = { until: 0 }
let currentRpc = NETWORK.rpc
let connection = createClient(currentRpc)

/* =========================
DATABASE
========================= */
const dataDir = path.join(__dirname, "data")
fs.mkdirSync(dataDir, { recursive: true })

const db = new Database(path.join(dataDir, "avalanche-pchain-fuji-faucet.db"))

db.pragma("journal_mode = WAL")
db.pragma("synchronous = NORMAL")
db.pragma("foreign_keys = ON")
db.pragma("temp_store = MEMORY")

/* =========================
TABLE INIT
========================= */
db.exec(`
CREATE TABLE IF NOT EXISTS claims (
  wallet TEXT PRIMARY KEY,
  count INTEGER,
  last_claim INTEGER,
  day TEXT
);

CREATE TABLE IF NOT EXISTS ip_logs (
  ip TEXT,
  count INTEGER,
  day TEXT,
  PRIMARY KEY(ip, day)
);

CREATE TABLE IF NOT EXISTS datacenter_provider_logs (
  provider TEXT,
  txhash TEXT,
  created_at INTEGER,
  PRIMARY KEY(provider, txhash)
);

CREATE TABLE IF NOT EXISTS claim_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  wallet TEXT,
  ip TEXT,
  raw_ip TEXT,
  signature TEXT,
  amount REAL,
  rpc_used TEXT,
  asn TEXT,
  provider TEXT,
  country TEXT,
  city TEXT,
  reward_type TEXT,
  user_agent TEXT,
  status TEXT,
  response_time INTEGER,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS threat_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT,
  type TEXT,
  detail TEXT,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS asn_logs (
  asn TEXT,
  wallet TEXT,
  day TEXT,
  created_at INTEGER,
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
  updated_at INTEGER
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

CREATE INDEX IF NOT EXISTS idx_claim_logs_ip ON claim_logs(ip);
CREATE INDEX IF NOT EXISTS idx_claim_logs_wallet ON claim_logs(wallet);
CREATE INDEX IF NOT EXISTS idx_claim_logs_created ON claim_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_threat_logs_ip ON threat_logs(ip);
CREATE INDEX IF NOT EXISTS idx_threat_logs_created ON threat_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_asn_logs_day ON asn_logs(day);
CREATE INDEX IF NOT EXISTS idx_ip_cache_updated ON ip_cache(updated_at);
CREATE INDEX IF NOT EXISTS idx_datacenter_provider_logs_provider
ON datacenter_provider_logs(provider, created_at);
CREATE INDEX IF NOT EXISTS idx_comment_moderation_lookup
ON comment_moderation_tokens(token_hash, action, expires_at, used_at);
CREATE INDEX IF NOT EXISTS idx_comment_reply_tokens_lookup
ON comment_reply_tokens(token_hash, expires_at, used_at);
`)

/* =========================
ALTER SAFE
========================= */
function safeAlter(sql) {
  try {
    db.prepare(sql).run()
  } catch (err) {
    if (!String(err.message).includes("duplicate column")) {
      console.error("[DB MIGRATION ERROR]", err)
    }
  }
}

safeAlter("ALTER TABLE claim_logs ADD COLUMN raw_ip TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN rpc_used TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN asn TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN provider TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN country TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN city TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN reward_type TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN user_agent TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN client_hints TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN status TEXT")
safeAlter("ALTER TABLE ip_cache ADD COLUMN country_code TEXT")
safeAlter("ALTER TABLE ip_cache ADD COLUMN region TEXT")
safeAlter("ALTER TABLE comments ADD COLUMN deleted_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN restored_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN previous_status TEXT")
safeAlter("ALTER TABLE comments ADD COLUMN parent_id INTEGER")

function migrateCommentsDeletedStatus() {
  const table =
    db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'comments'").get()

  if (!table?.sql || table.sql.includes("'deleted'")) {
    return
  }

  const tx = db.transaction(() => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS comments_next (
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

      INSERT OR IGNORE INTO comments_next(
        id,
        network,
        display_name,
        email,
        message,
        status,
        ip,
        user_agent,
        created_at,
        approved_at,
        rejected_at,
        deleted_at,
        restored_at,
        previous_status,
        parent_id
      )
      SELECT
        id,
        network,
        display_name,
        email,
        message,
        status,
        ip,
        user_agent,
        created_at,
        approved_at,
        rejected_at,
        deleted_at,
        restored_at,
        previous_status,
        parent_id
      FROM comments;

      DROP TABLE comments;
      ALTER TABLE comments_next RENAME TO comments;
    `)
  })

  tx()
}

migrateCommentsDeletedStatus()

db.exec(`
CREATE INDEX IF NOT EXISTS idx_comments_public
ON comments(network, status, parent_id, created_at);

CREATE INDEX IF NOT EXISTS idx_comments_created
ON comments(created_at);

CREATE INDEX IF NOT EXISTS idx_comments_parent
ON comments(parent_id, status, created_at);
`)

/* =========================
PREPARED STATEMENTS
========================= */
const stmtGetClaim = db.prepare("SELECT * FROM claims WHERE wallet = ?")
const stmtGetIPLog = db.prepare(`
  SELECT * FROM ip_logs
  WHERE ip = ?
  AND day = ?
`)
const stmtUpsertClaim = db.prepare(`
  INSERT OR REPLACE INTO claims(wallet, count, last_claim, day)
  VALUES(?, ?, ?, ?)
`)
const stmtUpsertIPLog = db.prepare(`
  INSERT OR REPLACE INTO ip_logs(ip, count, day)
  VALUES(?, ?, ?)
`)
const stmtCountDatacenterProviderLog = db.prepare(`
  SELECT COUNT(*) as total
  FROM datacenter_provider_logs
  WHERE provider = ?
  AND created_at >= ?
`)
const stmtInsertDatacenterProviderLog = db.prepare(`
  INSERT OR IGNORE INTO datacenter_provider_logs(
    provider,
    txhash,
    created_at
  )
  VALUES(?, ?, ?)
`)
const stmtInsertClaimLog = db.prepare(`
  INSERT INTO claim_logs(
    wallet,
    ip,
    raw_ip,
    signature,
    amount,
    rpc_used,
    asn,
    provider,
    country,
    city,
    reward_type,
    user_agent,
    client_hints,
    status,
    response_time,
    created_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`)
const stmtInsertThreat = db.prepare(`
  INSERT INTO threat_logs(ip, type, detail, created_at)
  VALUES(?, ?, ?, ?)
`)
const stmtInsertASNLog = db.prepare(`
  INSERT OR IGNORE INTO asn_logs(asn, wallet, day, created_at)
  VALUES(?, ?, ?, ?)
`)
const stmtCountASNLog = db.prepare(`
  SELECT COUNT(DISTINCT wallet) as total
  FROM asn_logs
  WHERE asn = ?
  AND day = ?
`)

const stmtGetIPCache = db.prepare(`
  SELECT *
  FROM ip_cache
  WHERE ip = ?
`)

const stmtUpsertIPCache = db.prepare(`
  INSERT INTO ip_cache(
    ip,
    org,
    asn,
    country,
    country_code,
    city,
    region,
    provider,
    source,
    updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(ip)
  DO UPDATE SET
    org = excluded.org,
    asn = excluded.asn,
    country = excluded.country,
    country_code = excluded.country_code,
    city = excluded.city,
    region = excluded.region,
    provider = excluded.provider,
    source = excluded.source,
    updated_at = excluded.updated_at
`)

/* =========================
WALLET
========================= */
let walletAddress = ""

/* =========================
SHARED CLAIM SECURITY
========================= */
const runClaimSecurity = createClaimSecurityRunner({
  engine: "avax",
  persistentState: createPersistentSecurityState({ db, engine: "avax" }),
  config: {
    shieldState,
    enabled: NETWORK.enable,
    cooldown: COOLDOWN,
    maxClaims: MAX_CLAIMS,
    ipDailyLimit: IP_DAILY_LIMIT,
    unknownProviderDailyLimit: UNKNOWN_PROVIDER_DAILY_LIMIT,
    unknownProviderBurstLimit: UNKNOWN_PROVIDER_BURST_LIMIT,
    maxBurst: MAX_BURST,
    ipWindowMs: IP_WINDOW,
    providerLimit: DATACENTER_PROVIDER_LIMIT,
    datacenterWindowMs: DATACENTER_PROVIDER_WINDOW,
    clusterWalletLimit: ATTACK_CLUSTER_WALLET_LIMIT,
    clusterIPLimit: ATTACK_CLUSTER_IP_LIMIT,
    shieldModeMs: SHIELD_MODE_MS,
    datacenterDelayMs: DATACENTER_REQUEST_DELAY_MS,
    multiWalletWarningDelayMs: MULTI_WALLET_WARNING_DELAY_MS,
    threatDelayScore: THREAT_DELAY_SCORE,
    threatDelayMs: THREAT_DELAY_MS,
    threatBlockScore: THREAT_BLOCK_SCORE,
    threatDecayMs: THREAT_DECAY_MS,
    walletLockTtlMs: ADDRESS_LOCK_TTL
  },
  helpers: () => ({
    normalizeIP, getIPIntel, getDatacenterProviderKey, logThreat,
    addThreatScore, getThreatScore, trackAttackCluster, canNotifyDatacenter,
    trackIPAddresses, getIPLevel, verifyHCaptcha, trackASN, lockWallet,
    ipRequests
  }),
  getMonitor: () => monitor,
  isVerified,
  validateAddress: isValidPChainAddress,
  getClaim: address => stmtGetClaim.get(address),
  getIPLog: (ip, day) => stmtGetIPLog.get(ip, day),
  getProviderCount: key => Number(stmtCountDatacenterProviderLog.get(key, now() - DATACENTER_PROVIDER_WINDOW)?.total || 0),
  notifyProviderLimit,
  now,
  todayUTC,
  sleep
})


/* =========================
UTILS
========================= */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

function now() {
  return Date.now()
}

function todayUTC() {
  return new Date().toISOString().slice(0, 10)
}

function ok(res, data = {}) {
  return res.json({
    success: true,
    ...data
  })
}

function parseTokenAmountToNano(amount) {
  const value = String(amount || "").trim()
  const precision = NETWORK.decimals

  if (!new RegExp(`^\\d+(?:\\.\\d{1,${precision}})?$`).test(value)) {
    throw new Error(`Invalid ${NETWORK.symbol} amount: ${amount}`)
  }

  const [whole, fraction = ""] = value.split(".")
  return BigInt(whole) * 10n ** BigInt(precision) + BigInt(fraction.padEnd(precision, "0"))
}

function formatNanoToken(value, decimals = 4) {
  const nano = BigInt(value || 0)
  const scale = 10n ** BigInt(NETWORK.decimals)
  const whole = nano / scale
  const fraction = String(nano % scale).padStart(NETWORK.decimals, "0")
  const trimmed = fraction.slice(0, decimals).replace(/0+$/, "")
  return Number(`${whole}${trimmed ? `.${trimmed}` : ""}`)
}

async function getWalletAddress() {
  if (!walletAddress) {
    walletAddress = createClient(NETWORK.rpc).getFaucetAddress()
  }

  return walletAddress
}

function fail(res, error, code = 200, extra = {}) {
  return res.status(code).json({
    success: false,
    error,
    ...extra
  })
}

function publicErrorMessage(err) {
  const msg = String(err?.message || "").toLowerCase()

  if (
    msg.includes("timeout") ||
    msg.includes("network") ||
    msg.includes("socket") ||
    msg.includes("429") ||
    msg.includes("503") ||
    msg.includes("fetch") ||
    msg.includes("gas") ||
    msg.includes("balance") ||
    msg.includes("account")
  ) {
    return "Faucet is busy. Please try again in a moment."
  }

  return "Request could not be completed. Please try again."
}

/* =========================
SHARED SECURITY
========================= */
const {
  normalizeIP, normalizeProviderKey, getDatacenterProviderKey, addThreatScore,
  getThreatScore, logThreat, trackIPAddresses, trackAttackCluster, getIPLevel,
  trackASN, getIPIntel, getDatacenterLimitInfo, getDatacenterProviderCount,
  isDatacenterProviderLimited, handleDatacenterRequest, processResidentialRequest,
  canNotifyDatacenter, lockWallet, unlockWallet, verifyTurnstile, verifyHCaptcha
} = createEngineSecurity({
  config: {
    ADDRESS_LOCK_TTL, ADDRESS_WINDOW, ATTACK_CLUSTER_IP_LIMIT,
    ATTACK_CLUSTER_WALLET_LIMIT, DATACENTER_ALERT_TTL,
    DATACENTER_PROVIDER_LIMIT, DATACENTER_PROVIDER_WINDOW, DATACENTER_REGEX,
    IPINFO_TOKEN, IP_INTEL_CACHE_TTL, IP_INTEL_FAILURE_LIMIT,
    IP_INTEL_PROVIDER_COOLDOWN, IP_INTEL_PROVIDER_TIMEOUT, IP_INTEL_SQLITE_TTL,
    IP_WINDOW, MAX_BURST, MULTI_WALLET_ABUSE_LIMIT,
    MULTI_WALLET_WARNING_LIMIT, MULTI_WALLET_WARNING_DELAY_MS, SHIELD_MODE_MS
  },
  statements: {
    stmtCountASNLog, stmtCountDatacenterProviderLog, stmtGetIPCache,
    stmtInsertASNLog, stmtInsertThreat, stmtUpsertIPCache
  },
  state: {
    attackClusters, datacenterAlertCooldown, ipAddressMap, ipIntelCache,
    ipIntelProviderHealth, ipRequests, shieldState, threatScores, walletLocks
  },
  fetchFn,
  now,
  todayUTC,
  sleep,
  getMonitor: () => monitor
})


/* =========================
RESPONSE HELPERS
========================= */
function ok(res, data = {}) {
  return res.json({
    success: true,
    ...data
  })
}

function fail(res, responseCode, statusCode = 200, extra = {}) {
  return res.status(statusCode).json({
    success: false,
    code: responseCode,
    ...extra
  })
}

/* =========================
 PUBLIC ERROR CODE
========================= */
function publicErrorCode(err) {
  const msg = String(err?.message || "").toLowerCase()

  if (
    msg.includes("timeout") ||
    msg.includes("network") ||
    msg.includes("socket") ||
    msg.includes("gateway") ||
    msg.includes("missing response") ||
    msg.includes("econn") ||
    msg.includes("etimedout") ||
    msg.includes("429") ||
    msg.includes("503")
  ) {
    return "FAUCET_BUSY"
  }

  if (msg.includes("insufficient") || msg.includes("not enough funds")) {
    return "FAUCET_LOW_BALANCE"
  }

  return "UNKNOWN_ERROR"
}

/* =========================
RPC MANAGER
========================= */
function getRpcList() {
  const list = []

  if (NETWORK.rpc) list.push(NETWORK.rpc)

  if (Array.isArray(NETWORK.fallbackRpc)) {
    for (const rpc of NETWORK.fallbackRpc) {
      if (rpc && !list.includes(rpc)) {
        list.push(rpc)
      }
    }
  }

  return list
}

function createClient(rpc) {
  const endpoint = new URL(getPChainBaseUrl(rpc))
  const avalanche = new Avalanche(
    endpoint.hostname,
    endpoint.port ? Number(endpoint.port) : 443,
    endpoint.protocol.replace(":", ""),
    NETWORK.networkId
  )
  const pChain = avalanche.PChain()
  const keychain = pChain.keyChain()
  const privateKey = normalizePChainPrivateKey(
    process.env.AVAX_PCHAIN_PRIVATE_KEY
  )
  keychain.importKey(privateKey)

  function getFaucetAddress() {
    const [address] = keychain.getAddressStrings()
    if (!address) throw new Error("AVAX_PCHAIN_PRIVATE_KEY has no P-Chain address")
    return address
  }

  return {
    rpc,
    getFaucetAddress,
    async getLatestCheckpointSequenceNumber() {
      return pChain.getHeight()
    },
    async getBalance() {
      const address = getFaucetAddress()
      const response = await fetchPChainRpc(rpc, "platform.getBalance", {
        addresses: [address]
      })

      return {
        totalBalance: String(response.balance || "0"),
        availableBalance: String(response.unlocked || response.balance || "0")
      }
    },
    getTransactionFee() {
      return BigInt(pChain.getDefaultTxFee().toString())
    },
    async sendTokens(receiverId, amountNano) {
      const sender = getFaucetAddress()
      const senderAddresses = keychain.getAddresses()
      const senderAddress = senderAddresses[0]
      if (!senderAddress) {
        throw new Error("AVAX_PCHAIN_PRIVATE_KEY has no signing address")
      }

      const { utxos: utxoSet } = await pChain.getUTXOs([sender])
      const assetId = await pChain.getAVAXAssetID()
      const fee = pChain.getDefaultTxFee()
      const claimAmount = new BN(String(amountNano))
      const inputs = []
      let inputAmount = new BN(0)
      const requiredAmount = claimAmount.add(fee)

      for (const utxo of utxoSet.getAllUTXOs()) {
        if (!utxo.getAssetID().equals(assetId)) continue

        const output = utxo.getOutput()
        if (!output || typeof output.getAmount !== "function") continue

        const amount = output.getAmount().clone()
        const input = new SECPTransferInput(amount)
        input.addSignatureIdx(0, senderAddress)

        inputs.push(
          new TransferableInput(
            utxo.getTxID(),
            utxo.getOutputIdx(),
            assetId,
            input
          )
        )
        inputAmount = inputAmount.add(amount)

        if (inputAmount.gte(requiredAmount)) break
      }

      if (inputAmount.lt(requiredAmount)) {
        throw new Error("Insufficient unlocked P-Chain AVAX for claim and fee")
      }

      const locktime = new BN(0)
      const outputs = [
        new TransferableOutput(
          assetId,
          new SECPTransferOutput(
            claimAmount,
            [pChain.parseAddress(receiverId)],
            locktime,
            1
          )
        )
      ]

      const change = inputAmount.sub(requiredAmount)
      if (change.gt(new BN(0))) {
        outputs.push(
          new TransferableOutput(
            assetId,
            new SECPTransferOutput(change, [senderAddress], locktime, 1)
          )
        )
      }

      const baseTx = new BaseTx(
        NETWORK.networkId,
        BinTools.getInstance().cb58Decode(pChain.getBlockchainID()),
        outputs,
        inputs,
        Buffer.alloc(0)
      )
      baseTx.getTxType = () => PCHAIN_NATIVE_BASE_TX_TYPE_ID
      const unsignedTx = new UnsignedTx(baseTx)
      const signedTx = unsignedTx.sign(keychain)
      return pChain.issueTx(signedTx)
    },
    async waitForTransaction(hash) {
      const deadline = now() + TX_CONFIRM_TIMEOUT

      while (now() < deadline) {
        const result = await fetchPChainRpc(rpc, "platform.getTxStatus", {
          txID: hash
        })
        const status = String(result.status || result || "")

        if (status === "Accepted" || status === "Committed") {
          return result
        }

        if (
          status === "Rejected" ||
          status === "Dropped" ||
          status === "Aborted"
        ) {
          throw new Error(
            `P-Chain transaction ${status.toLowerCase()}: ${result.reason || "no reason provided"}`
          )
        }

        await sleep(1000)
      }

      throw new Error("P-Chain transaction confirmation timeout")
    }
  }
}

async function fetchPChainRpc(rpc, method, params = {}) {
  const endpoint = getPChainRpcUrl(rpc)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 10000)

  try {
    const response = await fetchFn(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method,
        params
      }),
      signal: controller.signal
    })

    if (!response.ok) {
      throw new Error(`P-Chain RPC HTTP ${response.status}`)
    }

    const payload = await response.json()

    if (payload.error) {
      throw new Error(payload.error.message || `P-Chain RPC ${method} failed`)
    }

    return payload.result || {}
  } finally {
    clearTimeout(timer)
  }
}

function getPChainBaseUrl(rpc) {
  return String(rpc || "")
    .trim()
    .replace(/\/(?:ext\/bc\/P|ext\/P)\/?$/i, "")
    .replace(/\/$/, "")
}

function getPChainRpcUrl(rpc) {
  const value = String(rpc || "").trim().replace(/\/$/, "")

  if (/\/ext\/bc\/P$/i.test(value) || /\/ext\/P$/i.test(value)) {
    return value
  }

  return `${value}/ext/bc/P`
}

function normalizePChainPrivateKey(value) {
  const raw = String(value || "").trim()

  if (!raw) {
    throw new Error("AVAX_PCHAIN_PRIVATE_KEY is missing")
  }

  if (/^0x[0-9a-f]{64}$/i.test(raw) || /^[0-9a-f]{64}$/i.test(raw)) {
    const hex = raw.replace(/^0x/i, "")
    const encoded = BinTools.getInstance().cb58Encode(
      Buffer.from(hex, "hex")
    )

    return `PrivateKey-${encoded}`
  }

  if (!raw.startsWith("PrivateKey-")) {
    throw new Error(
      "AVAX_PCHAIN_PRIVATE_KEY must be a 64-character hex key (with optional 0x) or Avalanche PrivateKey-... format"
    )
  }

  const encoded = raw.slice("PrivateKey-".length)

  try {
    const decoded = BinTools.getInstance().cb58Decode(encoded)

    if (decoded.length !== 32) {
      throw new Error("wrong key length")
    }
  } catch (_) {
    throw new Error(
      "AVAX_PCHAIN_PRIVATE_KEY has an invalid Avalanche PrivateKey-... checksum or payload"
    )
  }

  return raw
}

async function refreshConnection() {
  const oldRpc = currentRpc

  for (const rpc of getRpcList()) {
    try {
      const test = createClient(rpc)
      await test.getLatestCheckpointSequenceNumber()

      connection = test
      currentRpc = rpc
      rpcHealth.set(rpc, {
        failed: false,
        updatedAt: now()
      })

      if (oldRpc !== rpc) {
        monitor.notifyRpcSwitch?.(oldRpc, rpc)
      }

      return connection
    } catch (err) {
      rpcHealth.set(rpc, {
        failed: true,
        updatedAt: now(),
        error: err.message
      })
    }
  }

  throw new Error("All RPC failed")
}

function getConnection() {
  return connection
}

function getCurrentRpc() {
  return currentRpc
}

/* =========================
TX QUEUE
========================= */
function queueTx(task) {

  queueSize++
  queueActive = true

  const next = txQueue
    .catch(() => undefined)
    .then(task)
    .catch(err => {
      console.error("[QUEUE ERROR]", err)
      throw err
    })

  txQueue = next
    .finally(() => {

      queueSize--

      if (queueSize < 0) {
        queueSize = 0
      }

      queueActive =
        queueSize > 0

    })
    .catch(() => undefined)

  return next

}

/* =========================
AVALANCHE P-CHAIN ADDRESS
========================= */
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

function bech32Polymod(values) {
  const generators = [
    0x3b6a57b2,
    0x26508e6d,
    0x1ea119fa,
    0x3d4233dd,
    0x2a1462b3
  ]

  let checksum = 1

  for (const value of values) {
    const top = checksum >> 25
    checksum = ((checksum & 0x1ffffff) << 5) ^ value

    for (let i = 0; i < generators.length; i += 1) {
      if ((top >> i) & 1) {
        checksum ^= generators[i]
      }
    }
  }

  return checksum
}

function expandBech32Prefix(prefix) {
  const values = []

  for (const char of prefix) {
    values.push(char.charCodeAt(0) >> 5)
  }

  values.push(0)

  for (const char of prefix) {
    values.push(char.charCodeAt(0) & 31)
  }

  return values
}

function convertBech32Bits(data, fromBits, toBits, pad) {
  let acc = 0
  let bits = 0
  const result = []
  const maxValue = (1 << toBits) - 1

  for (const value of data) {
    if (value < 0 || value >> fromBits) {
      return null
    }

    acc = (acc << fromBits) | value
    bits += fromBits

    while (bits >= toBits) {
      bits -= toBits
      result.push((acc >> bits) & maxValue)
    }
  }

  if (pad) {
    if (bits > 0) {
      result.push((acc << (toBits - bits)) & maxValue)
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxValue)) {
    return null
  }

  return result
}

function normalizePChainAddress(address) {
  const value = String(address || "").trim()

  return value.toLowerCase().startsWith("fuji1")
    ? `P-${value}`
    : value
}

function isValidPChainAddress(address) {
  const value = normalizePChainAddress(address)

  if (!value.startsWith("P-")) {
    return false
  }

  const bech32Address = value.slice(2)

  if (bech32Address !== bech32Address.toLowerCase() && bech32Address !== bech32Address.toUpperCase()) {
    return false
  }

  const normalized = bech32Address.toLowerCase()

  if (!normalized.startsWith(`${NETWORK.hrp}1`)) {
    return false
  }

  if (normalized.length < 39 || normalized.length > 80) {
    return false
  }

  const separatorIndex = normalized.lastIndexOf("1")

  if (separatorIndex < 1 || separatorIndex + 7 > normalized.length) {
    return false
  }

  const prefix = normalized.slice(0, separatorIndex)
  const encodedData = normalized.slice(separatorIndex + 1)
  const words = []

  for (const char of encodedData) {
    const word = BECH32_CHARSET.indexOf(char)

    if (word === -1) {
      return false
    }

    words.push(word)
  }

  if (bech32Polymod([...expandBech32Prefix(prefix), ...words]) !== 1) {
    return false
  }

  const payload = words.slice(0, -6)
  const bytes = convertBech32Bits(payload, 5, 8, false)

  return prefix === NETWORK.hrp && bytes?.length === 20
}

/* =========================
SEND TX RETRY
========================= */
async function sendTxRetry(toAddress, amountNano = CLAIM_NANO, retries = 3) {
  let lastError = null

  for (let i = 0; i < retries; i += 1) {
    try {
      const client = getConnection()

      const result = await Promise.race([
        client.sendTokens(toAddress, amountNano),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error("TX send timeout")),
            TX_CONFIRM_TIMEOUT
          )
        )
      ])

      return {
        digest: String(result),
        result
      }

    } catch (err) {

      lastError = err

      console.error(
        `[TX RETRY ${i + 1}]`,
        err.message
      )

      await refreshConnection()

      await sleep(1500)

    }
  }

  throw lastError
}

function formatPChainGasFee() {
  // This native P-Chain transfer burns the configured P-Chain transaction fee.
  return formatNanoToken(getConnection().getTransactionFee(), 9)
}

/* =========================
MONITOR
========================= */
let monitor = {
  notifyTx() {},
  notifyError() {},
  notifyLowBalance() {},
  notifyAbuse() {},
  notifyThreat() {},
  notifyProviderLimit() {},
  notifyRpcSwitch() {},
  notifyServerOnline() {}
}

try {
  let startMonitor

  startMonitor = require("./services/monitor")

  monitor = startMonitor({
    db,
    network: NETWORK,
    getConnection,
    getCurrentRpc,
    refreshConnection,
    getWalletAddress,
    threatScores
  })
} catch (err) {
  console.log("[MONITOR ERROR]", err.message)
}

function notifyProviderLimit(data) {
  if (typeof monitor.notifyProviderLimit === "function") {
    monitor.notifyProviderLimit(data)
    return
  }

  monitor.notifyThreat({
    ip: data.ip,
    type: "datacenter-provider-limit",
    detail: data.provider || data.limitKey || "",
    provider: data.providerOrg || data.provider || "",
    asn: data.asn || "",
    limitKey: data.limitKey || ""
  })
}

/* =========================
AUTO WAL CHECKPOINT
========================= */
setInterval(() => {
  try {
    db.pragma("wal_checkpoint(TRUNCATE)")
  } catch (err) {
    console.error("[WAL ERROR]", err.message)
  }
}, 30 * 60 * 1000)

/* =========================
AUTO CLEANUP
========================= */
setInterval(() => {
  try {
    const expired = now() - 30 * 24 * 60 * 60 * 1000

    db.prepare("DELETE FROM claim_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM threat_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM asn_logs WHERE created_at < ?").run(expired)
    db.prepare("DELETE FROM datacenter_provider_logs WHERE created_at < ?")
      .run(now() - DATACENTER_PROVIDER_WINDOW * 2)
  } catch (err) {
    console.error("[DB CLEANUP ERROR]", err.message)
  }
}, 12 * 60 * 60 * 1000)

/* =========================
BURST CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, logs] of ipRequests) {
    const filtered = logs.filter(time => current - time < IP_WINDOW)

    if (filtered.length) {
      ipRequests.set(ip, filtered)
    } else {
      ipRequests.delete(ip)
    }
  }
}, 60000)

/* =========================
MULTI WALLET CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, records] of ipAddressMap) {
    const filtered = records.filter(item => current - item.time < ADDRESS_WINDOW)

    if (filtered.length) {
      ipAddressMap.set(ip, filtered)
    } else {
      ipAddressMap.delete(ip)
    }
  }
}, 10 * 60 * 1000)

/* =========================
ATTACK CLUSTER CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [key, records] of attackClusters) {
    const filtered = records.filter(item => current - item.time < 5000)

    if (filtered.length) {
      attackClusters.set(key, filtered)
    } else {
      attackClusters.delete(key)
    }
  }
}, 60 * 1000)

/* =========================
DATACENTER ALERT CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, value] of datacenterAlertCooldown) {
    if (current - value > DATACENTER_ALERT_TTL) {
      datacenterAlertCooldown.delete(ip)
    }
  }
}, 30 * 60 * 1000)

/* =========================
THREAT DECAY
========================= */
setInterval(() => {
  for (const [ip, score] of threatScores) {
    const next = Math.max(score - 1, 0)

    if (next <= 0) {
      threatScores.delete(ip)
    } else {
      threatScores.set(ip, next)
    }
  }
}, THREAT_DECAY_MS)

/* =========================
CONFIG API
========================= */
app.get("/api/config", (req, res) => {
  return ok(res, {
    enable: NETWORK.enable,
    name: NETWORK.name,
    symbol: NETWORK.symbol,
    explorer: NETWORK.explorer,
    amount: NETWORK.amount,
    network: "fuji"
  })
})

/* =========================
STATS API
========================= */
app.get("/api/stats", (req, res) => {
  const total = db.prepare(`
    SELECT COUNT(*) as total
    FROM claim_logs
    WHERE status = 'success'
  `).get()

  const distributed = db.prepare(`
    SELECT SUM(amount) as total
    FROM claim_logs
    WHERE status = 'success'
  `).get()

  const avg = db.prepare(`
    SELECT AVG(response_time) as avg
    FROM claim_logs
    WHERE status = 'success'
  `).get()

  return ok(res, {
    claims: total?.total || 0,
    amount: Number(distributed?.total || 0).toFixed(2),
    avgLatency: Math.round(avg?.avg || 0),
    symbol: NETWORK.symbol
  })
})

/* =========================
STATUS API
========================= */
app.get("/api/status", async (req, res) => {
  try {
    const startedAt = now()
    const checkpoint = await getConnection().getLatestCheckpointSequenceNumber()
    const balanceData = await getConnection().getBalance()
    const balanceNano = BigInt(balanceData.totalBalance || "0")
    const avaxBalance = formatNanoToken(balanceNano)

    const avg = db.prepare(`
      SELECT AVG(response_time) AS avg
      FROM (
        SELECT response_time
        FROM claim_logs
        WHERE status = 'success'
        ORDER BY created_at DESC
        LIMIT 100
      )
    `).get()

    const avgResponseMs =
      Math.round(
        Number(avg?.avg || 0)
      )

    return ok(res, {
      online: NETWORK.enable === 1,
      avgResponseMs,
      rpc: currentRpc,
      checkpoint,
      latency: now() - startedAt,
      balance: avaxBalance.toFixed(4),
      available: balanceNano >= (
        CLAIM_NANO +
        MINIMUM_RESERVE_NANO +
        getConnection().getTransactionFee()
      ),
      faucetAddress: await getWalletAddress(),
      queue: queueActive,
      symbol: NETWORK.symbol
    })
  } catch (err) {
    monitor.notifyError(err)

    return ok(res, {
      online: NETWORK.enable === 1,
      avgResponseMs: 0,
      rpc: currentRpc,
      balance: "0.0000",
      available: false,
      queue: queueActive,
      symbol: NETWORK.symbol,
      message: "Network status is temporarily unavailable."
    })
  }
})

/* =========================
HEALTH API
========================= */
app.get("/health", async (req, res) => {
  try {
    const startedAt = now()
    const checkpoint = await getConnection().getLatestCheckpointSequenceNumber()
    const balanceData = await getConnection().getBalance()
    const balance = formatNanoToken(balanceData.totalBalance || "0")

    return ok(res, {
      rpc: currentRpc,
      checkpoint,
      latency: now() - startedAt,
      balance: balance.toFixed(4),
      symbol: NETWORK.symbol
    })
  } catch (err) {
    monitor.notifyError(err)
    return fail(res, "RPC unhealthy", 500)
  }
})

/* =========================
REQUEST API
========================= */
app.post("/api/request", async (req, res) => {

  const startedAt = now()

  try {
    const securityResult = await runClaimSecurity(req)
    if (securityResult.blocked) {
      return fail(
        res,
        securityResult.error,
        securityResult.statusCode,
        securityResult.extra
      )
    }

    const {
      rawIP,
      ip,
      address,
      userAgent,
      intel,
      datacenterProvider,
      datacenterLimitKey,
      ipData,
      claim,
      current,
      today,
      isUnknownProvider,
      isUnknownBurst,
      commitTransactionQuota,
      releaseClaimLocks
    } = securityResult
    const clientHints = getClientHints(req.headers)

    try {

      /* =========================
      BALANCE CHECK
      ========================= */
      const balanceData = await getConnection().getBalance()

      const balanceNano =
        BigInt(balanceData.totalBalance || "0")

      const avaxBalance =
        formatNanoToken(balanceNano)

      const transactionFee = getConnection().getTransactionFee()
      const requiredNano =
        CLAIM_NANO + MINIMUM_RESERVE_NANO + transactionFee

      /* =========================
      REWARD TYPE
      ========================= */
      const isSuspiciousProvider =
        intel.isDatacenter ||
        isUnknownProvider ||
        isUnknownBurst

      const rewardType =
        isSuspiciousProvider
          ? "suspicious-mini"
          : "normal"

      /* =========================
      CLAIM AMOUNT
      ========================= */
      const miniNano =
        CLAIM_NANO / MINI_REWARD_DIVISOR

      const claimNano =
        isSuspiciousProvider
          ? (
              miniNano > 0n
                ? miniNano
                : 1n
            )
          : CLAIM_NANO

      const claimAmount =
        formatNanoToken(claimNano, 9)

      /* =========================
      LOW BALANCE
      ========================= */
      if (avaxBalance < MINIMUM_RESERVE) {

        monitor.notifyLowBalance(
          avaxBalance
        )

      }

      /* =========================
      BALANCE CHECK
      ========================= */
      if (balanceNano < requiredNano) {

        return fail(
          res,
          "FAUCET_LOW_BALANCE"
        )

      }

      /* =========================
      SEND TX
      ========================= */
      const tx =
        await queueTx(() =>
          sendTxRetry(address, claimNano)
        )
      commitTransactionQuota?.(tx.digest)

      const txResult =
        await Promise.race([
          getConnection().waitForTransaction(tx.digest),
          new Promise((_, reject) =>
            setTimeout(
              () => reject(new Error("TX confirmation timeout")),
              TX_CONFIRM_TIMEOUT
            )
          )
        ])

      const signature =
        tx.digest

      const gasFee =
        formatPChainGasFee(txResult || tx.result)

      let postTransactionBalance
      try {
        const postTransactionBalanceData = await getConnection().getBalance()
        postTransactionBalance = formatNanoToken(
          postTransactionBalanceData.totalBalance || "0",
          9
        )
      } catch (balanceError) {
        console.error("[POST-TX BALANCE ERROR]", balanceError.message)
        postTransactionBalance = formatNanoToken(
          balanceNano - claimNano - transactionFee,
          9
        )
      }

      const responseTime =
        now() - startedAt

      /* =========================
      SAVE CLAIM
      ========================= */
      stmtUpsertClaim.run(address, claim.count + 1, now(), today)

      if (!intel.isDatacenter) {
        stmtUpsertIPLog.run(ip, ipData.count + 1, today)
      }

      if (intel.isDatacenter) {
        stmtInsertDatacenterProviderLog.run(
          datacenterLimitKey,
          signature,
          now()
        )
      }

      stmtInsertClaimLog.run(
        address,
        ip,
        rawIP,
        signature,
        claimAmount,
        currentRpc,
        intel.asn || "",
        intel.org || "",
        intel.country || "",
        intel.city || "",
        rewardType,
        userAgent,
        JSON.stringify(clientHints),
        "success",
        responseTime,
        now()
      )

      homeStats.recordClaim({
        claimedAt: now(),
        network: NETWORK.slug,
        networkName: NETWORK.name
      })

      /* =========================
      MONITOR SUCCESS
      ========================= */
      monitor.notifyTx({
        wallet: address,
        ip,
        rawIP,
        userAgent,
        clientHints,
        amount: claimAmount,
        balance: postTransactionBalance,
        signature,
        gasFee,
        responseTime,
        rpc: currentRpc,
        asn: intel.asn || "",
        provider: intel.org || "",
        intel,
        datacenterProvider: intel.isDatacenter ? datacenterProvider : "",
        datacenterLimitKey: intel.isDatacenter ? datacenterLimitKey : "",
        rewardType,
        country: intel.country || "",
        city: intel.city || ""
      })

      /* =========================
      SUCCESS RESPONSE
      ========================= */
      return ok(res, {
        hash: signature,
        responseTime,
        rpc: currentRpc,
        explorer: `${NETWORK.explorer}/tx/${encodeURIComponent(signature)}`,
        cooldown: Math.ceil(COOLDOWN / 60000),
        cooldownMs: COOLDOWN,
        nextClaimAt: now() + COOLDOWN
      })
    } finally {
      releaseClaimLocks()
    }
  } catch (err) {
    console.error("[REQUEST ERROR]", err)
    monitor.notifyError(err)

    return fail(res, publicErrorCode(err), 500)
  }
})

/* =========================
COMMENT ROUTES
========================= */
app.use(createCommentsRoutes({
  db,
  networks,
  fetchFn,
  asset: assetPath => `${BASE_PATH}${asset(assetPath)}`,
  basePath: BASE_PATH
}))

/* =========================
GRACEFUL SHUTDOWN
========================= */
let shuttingDown = false

function shutdown(signal) {
  if (shuttingDown) return

  shuttingDown = true
  console.log(`[SHUTDOWN] ${signal}`)

  try {
    db.pragma("wal_checkpoint(TRUNCATE)")
    db.close()
  } catch (err) {
    console.error("[SHUTDOWN ERROR]", err)
  }

  process.exit(0)
}

process.on("SIGINT", () => shutdown("SIGINT"))
process.on("SIGTERM", () => shutdown("SIGTERM"))

/* =========================
START
========================= */
app.listen(PORT, () => {
  console.log(`${NETWORK.name} Faucet V2 running on ${PORT}`)

  getWalletAddress().then(address =>
    monitor.notifyServerOnline?.({
      port: PORT,
      rpc: currentRpc,
      wallet: address
    })
  ).catch(err => {
    console.error("[WALLET INIT ERROR]", err.message)
  })
})
