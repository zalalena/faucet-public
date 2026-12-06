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
TON SDK IMPORT
========================= */
const {
  Address,
  TonClient,
  WalletContractV5R1,
  internal,
  toNano
} = require("@ton/ton")
const { mnemonicToPrivateKey, mnemonicValidate } = require("@ton/crypto")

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
const NETWORK = networks.ton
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
  engine: "ton",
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
// faucet.zalalena.com/ton/* path without a second Node process.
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
  "TON_FAUCET_MNEMONIC",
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

/* =========================
CONFIG
========================= */
const PORT = Number(process.env.PORT || 3033)
const CLAIM_AMOUNT = String(NETWORK.amount)
const CLAIM_NANO = parseTonToNano(CLAIM_AMOUNT)
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const MINIMUM_RESERVE = Number(process.env.MINIMUM_RESERVE || 1)
const MINIMUM_RESERVE_NANO = parseTonToNano(String(MINIMUM_RESERVE))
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

const db = new Database(path.join(dataDir, "ton-testnet-faucet.db"))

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
let walletKeyPair = null
let wallet = null
let walletAddress = ""

async function initializeWallet() {
  const mnemonic = String(process.env.TON_FAUCET_MNEMONIC || "")
    .trim()
    .replace(/\s+/g, " ")
  const words = mnemonic ? mnemonic.split(" ") : []

  if (words.length !== 24 || !(await mnemonicValidate(words))) {
    throw new Error("TON_FAUCET_MNEMONIC must be a valid 24-word TON mnemonic")
  }

  walletKeyPair = await mnemonicToPrivateKey(words)
  wallet = WalletContractV5R1.create({
    workchain: 0,
    publicKey: walletKeyPair.publicKey,
    walletId: { networkGlobalId: -3 }
  })
  walletAddress = wallet.address.toString({ urlSafe: true, bounceable: false, testOnly: true })
}

/* =========================
SHARED CLAIM SECURITY
========================= */
const runClaimSecurity = createClaimSecurityRunner({
  engine: "ton",
  persistentState: createPersistentSecurityState({ db, engine: "ton" }),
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
  validateAddress: isValidTonAddress,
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

function parseTonToNano(amount) {
  try {
    return toNano(String(amount))
  } catch (_) {
    throw new Error(`Invalid TON amount: ${amount}`)
  }
}

function formatNanoTon(value, decimals = 4) {
  const nano = BigInt(value)
  const whole = nano / 1_000_000_000n
  const fraction = (nano % 1_000_000_000n)
    .toString()
    .padStart(9, "0")
    .slice(0, Math.max(0, Math.min(9, decimals)))
    .replace(/0+$/, "")
  return fraction ? `${whole}.${fraction}` : whole.toString()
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
    msg.includes("toncenter") ||
    msg.includes("balance") ||
    msg.includes("seqno")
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
  fetchFn, now, todayUTC, sleep, getMonitor: () => monitor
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

function isToncenterEndpoint(rpc) {
  try {
    const host = new URL(rpc).hostname.toLowerCase()
    return host === "toncenter.com" || host.endsWith(".toncenter.com")
  } catch (_) {
    return false
  }
}

function getToncenterApiKey() {
  return String(process.env.TONCENTER_API_KEY || "").trim()
}

function isUnauthorizedRpcError(err) {
  return (
    Number(err?.response?.status) === 401 ||
    /api key (?:does not exist|invalid|unauthorized)|unauthorized/i.test(
      String(err?.message || "")
    )
  )
}

function createClient(rpc, apiKey = getToncenterApiKey()) {
  const client = new TonClient({
    endpoint: rpc,
    // TON Center keys are only meaningful for TON Center hosts. Do not leak one
    // to a separately configured fallback RPC provider.
    apiKey: isToncenterEndpoint(rpc) ? apiKey || undefined : undefined
  })

  return {
    rpc,
    async getLatestCheckpointSequenceNumber() {
      const masterchain = await client.getMasterchainInfo()
      return masterchain?.latestSeqno || 0
    },
    async getBalance() {
      const balance = await client.getBalance(wallet.address)

      return {
        totalBalance: BigInt(balance)
      }
    },
    async getSeqno() {
      return client.open(wallet).getSeqno()
    },
    async sendTon(destination, amountNano) {
      const openedWallet = client.open(wallet)
      const seqno = await openedWallet.getSeqno()
      const transfer = await openedWallet.createTransfer({
        seqno,
        secretKey: walletKeyPair.secretKey,
        messages: [internal({
          to: destination,
          value: BigInt(amountNano),
          bounce: false
        })]
      })

      // The official TON SDK signs the external wallet message cell (BOC).
      const messageHash = Buffer.from(transfer.hash()).toString("hex")
      await client.sendExternalMessage(wallet, transfer)

      return {
        hash: messageHash,
        seqno,
        messageBoc: transfer.toBoc().toString("base64")
      }
    },
    async waitForTransaction(previousSeqno) {
      const startedAt = now()
      while (now() - startedAt < TX_CONFIRM_TIMEOUT) {
        const seqno = await client.open(wallet).getSeqno()
        if (seqno > previousSeqno) {
          const transactions = await client.getTransactions(wallet.address, { limit: 1 })
          const transaction = transactions[0]
          if (!transaction) return { seqno }

          return {
            seqno,
            hash: Buffer.from(transaction.hash()).toString("hex"),
            feeNano: BigInt(transaction.totalFees?.coins || 0)
          }
        }
        await sleep(2000)
      }
      throw new Error("TON transaction confirmation timeout")
    }
  }
}

async function refreshConnection() {
  const oldRpc = currentRpc

  for (const rpc of getRpcList()) {
    const apiKey = getToncenterApiKey()
    const attempts = [{ client: createClient(rpc, apiKey), publicFallback: false }]

    // A missing, revoked, or mainnet-only key must not take the Testnet faucet
    // offline. TON Center permits unauthenticated Testnet access at a lower rate.
    if (apiKey && isToncenterEndpoint(rpc)) {
      attempts.push({ client: createClient(rpc, ""), publicFallback: true })
    }

    for (const attempt of attempts) {
      try {
        await attempt.client.getLatestCheckpointSequenceNumber()

        connection = attempt.client
        currentRpc = rpc
        rpcHealth.set(rpc, {
          failed: false,
          updatedAt: now(),
          authentication: attempt.publicFallback ? "public" : apiKey ? "api-key" : "public"
        })

        if (attempt.publicFallback) {
          console.warn("[TON RPC] TON Center API key was rejected; using rate-limited public Testnet access. Replace or remove TONCENTER_API_KEY.")
        }

        if (oldRpc !== rpc) {
          monitor.notifyRpcSwitch?.(oldRpc, rpc)
        }

        return connection
      } catch (err) {
        if (!attempt.publicFallback && apiKey && isToncenterEndpoint(rpc) && isUnauthorizedRpcError(err)) {
          continue
        }

        rpcHealth.set(rpc, {
          failed: true,
          updatedAt: now(),
          error: err.message
        })
      }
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
      // Axios error objects may embed request headers, including API keys.
      console.error("[QUEUE ERROR]", err?.message || "Unknown queue error")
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
TON ADDRESS
========================= */
function isValidTonAddress(address) {
  const value = String(address || "").trim()
  try {
    Address.parse(value)
    return true
  } catch (_) {
    return false
  }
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
        client.sendTon(toAddress, amountNano),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error("TX send timeout")),
            TX_CONFIRM_TIMEOUT
          )
        )
      ])

      return {
        digest: result.hash,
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

function formatTonFee(result) {
  // TON fees are finalized by the validator after the external message runs.
  return formatNanoTon(result?.feeNano || 0n, 9)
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

function initializeMonitor() {
  try {
  let startMonitor

  startMonitor = require("./services/monitor")

    monitor = startMonitor({
      db,
      network: NETWORK,
      getConnection,
      getCurrentRpc,
      refreshConnection,
      wallet,
      walletAddress,
      threatScores
    })
  } catch (err) {
    console.log("[MONITOR ERROR]", err.message)
  }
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
    amount: NETWORK.amount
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
    const tonBalance = formatNanoTon(balanceNano, 4)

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
      balance: tonBalance,
      available: balanceNano >= CLAIM_NANO,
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
    const balance = formatNanoTon(balanceData.totalBalance || "0", 4)

    return ok(res, {
      rpc: currentRpc,
      checkpoint,
      latency: now() - startedAt,
      balance,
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

      const tonBalance =
        Number(formatNanoTon(balanceNano, 9))

      // Keep both the payout and a native TON operating reserve available.
      const requiredNano =
        CLAIM_NANO + MINIMUM_RESERVE_NANO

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
        formatNanoTon(claimNano, 9)

      /* =========================
      LOW BALANCE
      ========================= */
      if (tonBalance < MINIMUM_RESERVE) {

        monitor.notifyLowBalance(
          tonBalance
        )

      }

      /* =========================
      BALANCE CHECK
      ========================= */
      if (balanceNano < requiredNano) {

        return fail(
          res,
          "Faucet is busy. Please try again later."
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
          getConnection().waitForTransaction(tx.result.seqno),
          new Promise((_, reject) =>
            setTimeout(
              () => reject(new Error("TX confirmation timeout")),
              TX_CONFIRM_TIMEOUT
            )
          )
        ])

      const signature =
        txResult.hash || tx.digest

      const gasFee =
        formatTonFee(txResult)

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
        balance: tonBalance,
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
    // Never log a complete HTTP client error: its request config can contain
    // TONCENTER_API_KEY or other credentials.
    console.error("[REQUEST ERROR]", err?.message || "Unknown request error")
    monitor.notifyError(err)

    return fail(res, publicErrorMessage(err), 500)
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
initializeWallet()
  .then(async () => {
    await refreshConnection()
    initializeMonitor()
    app.listen(PORT, () => {
      console.log(`${NETWORK.name} Faucet V2 running on ${PORT}`)

      monitor.notifyServerOnline?.({
        port: PORT,
        rpc: currentRpc,
        wallet: walletAddress
      })
    })
  })
  .catch(err => {
    console.error("[INIT ERROR]", err.message)
    process.exit(1)
  })
