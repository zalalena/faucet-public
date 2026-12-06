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
  createTronSecurity,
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
TRON IMPORT
========================= */
const { TronWeb } = require("tronweb")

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
const NETWORK = networks.shasta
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
  engine: "tron",
  basePath: BASE_PATH,
  fetchFn
})

/* =========================
TRUST PROXY
========================= */
function parseTrustProxy(value) {
  if (!value) {
    return "loopback"
  }

  if (value === "true") {
    return true
  }

  if (value === "false") {
    return false
  }

  return value
}

app.set("trust proxy", parseTrustProxy(process.env.TRUST_PROXY))

// Keep the legacy root URL working while also accepting the canonical
// faucet.zalalena.com/tron/* path without a second Node process.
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
  "TRON_PRIVATE_KEY",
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
const PORT = Number(process.env.PORT || 3034)
const SUN_PER_TRX = 1_000_000
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const MINIMUM_RESERVE = Number(process.env.MINIMUM_RESERVE || 0.1)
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
const MINI_REWARD_DIVISOR = Number(process.env.MINI_REWARD_DIVISOR || 100)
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
const walletLocks = new Map()
const rpcHealth = new Map()
const threatScores = new Map()
const ipIntelCache = new Map()
const ipIntelProviderHealth = new Map()
const datacenterAlertCooldown = new Map()
const attackClusters = new Map()

const txQueues = new Map()
const queueSizes = new Map()

const shieldState = { until: 0 }

const networkStates = new Map()

/* =========================
DATABASE
========================= */
const dataDir = path.join(__dirname, "data")
fs.mkdirSync(dataDir, { recursive: true })

const db = new Database(path.join(dataDir, "tron-faucet.db"))

db.pragma("journal_mode = WAL")
db.pragma("synchronous = NORMAL")
db.pragma("foreign_keys = ON")
db.pragma("temp_store = MEMORY")
const persistentSecurityStates = new Map()
function getPersistentSecurityState(networkSlug) {
  const key = String(networkSlug || "tron")
  if (!persistentSecurityStates.has(key)) {
    persistentSecurityStates.set(
      key,
      createPersistentSecurityState({ db, engine: key })
    )
  }
  return persistentSecurityStates.get(key)
}

/* =========================
TABLE INIT
========================= */
db.exec(`
CREATE TABLE IF NOT EXISTS claims (
  network TEXT NOT NULL,
  wallet TEXT NOT NULL,
  count INTEGER,
  last_claim INTEGER,
  day TEXT,
  PRIMARY KEY(network, wallet)
);

CREATE TABLE IF NOT EXISTS ip_logs (
  network TEXT NOT NULL,
  ip TEXT,
  count INTEGER,
  day TEXT,
  PRIMARY KEY(network, ip, day)
);

CREATE TABLE IF NOT EXISTS datacenter_provider_logs (
  network TEXT NOT NULL,
  provider TEXT,
  txhash TEXT,
  created_at INTEGER,
  PRIMARY KEY(network, provider, txhash)
);

CREATE TABLE IF NOT EXISTS asn_logs (
  network TEXT NOT NULL,
  asn TEXT,
  wallet TEXT,
  day TEXT,
  created_at INTEGER,
  PRIMARY KEY(network, asn, wallet, day)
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

CREATE TABLE IF NOT EXISTS claim_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  network TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_claim_logs_network ON claim_logs(network);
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
const stmtGetClaim = db.prepare(`
  SELECT * FROM claims
  WHERE network = ? AND wallet = ?
`)

const stmtGetIPLog = db.prepare(`
  SELECT * FROM ip_logs
  WHERE network = ? AND ip = ?
  AND day = ?
`)

const stmtUpsertClaim = db.prepare(`
  INSERT OR REPLACE INTO claims(network, wallet, count, last_claim, day)
  VALUES(?, ?, ?, ?, ?)
`)

const stmtUpsertIPLog = db.prepare(`
  INSERT OR REPLACE INTO ip_logs(network, ip, count, day)
  VALUES(?, ?, ?, ?)
`)

const stmtCountDatacenterProviderLog = db.prepare(`
  SELECT COUNT(*) as total
  FROM datacenter_provider_logs
  WHERE network = ? AND provider = ?
  AND created_at >= ?
`)

const stmtInsertDatacenterProviderLog = db.prepare(`
  INSERT OR IGNORE INTO datacenter_provider_logs(
    network,
    provider,
    txhash,
    created_at
  )
  VALUES(?, ?, ?, ?)
`)

const stmtInsertASNLog = db.prepare(`
  INSERT OR IGNORE INTO asn_logs(network, asn, wallet, day, created_at)
  VALUES(?, ?, ?, ?, ?)
`)

const stmtCountASNLog = db.prepare(`
  SELECT COUNT(DISTINCT wallet) as total
  FROM asn_logs
  WHERE network = ? AND asn = ?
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

const stmtInsertClaimLog = db.prepare(`
  INSERT INTO claim_logs(
    network,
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
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`)

const stmtInsertThreat = db.prepare(`
  INSERT INTO threat_logs(ip, type, detail, created_at)
  VALUES(?, ?, ?, ?)
`)

/* =========================
TRON NETWORK STATE
========================= */
function resolveNetwork(value) {
  const slug = String(value || NETWORK.slug).trim().toLowerCase()
  return networks[slug] || null
}

function getNetworkState(network) {
  const config = typeof network === "string" ? resolveNetwork(network) : network
  if (!config) throw new Error("Network config not found")

  const cached = networkStates.get(config.slug)
  if (cached) return cached

  const privateKey = String(process.env.TRON_PRIVATE_KEY || "").trim()
  if (!/^[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error("TRON_PRIVATE_KEY must be a 64-character hexadecimal private key")
  }

  const client = new TronWeb({
    fullHost: config.rpc,
    privateKey,
    headers: process.env.TRON_PRO_API_KEY
      ? { "TRON-PRO-API-KEY": process.env.TRON_PRO_API_KEY }
      : {}
  })
  const state = {
    config,
    client,
    privateKey,
    address: client.defaultAddress.base58,
    currentRpc: config.rpc
  }
  networkStates.set(config.slug, state)
  return state
}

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

function fail(res, error, code = 200, extra = {}) {
  return res.status(code).json({
    success: false,
    error,
    ...extra
  })
}

/* =========================
PUBLIC ERROR
========================= */
function publicErrorMessage(err) {
  const msg = String(err?.message || "").toLowerCase()

  if (
    msg.includes("timeout") ||
    msg.includes("network") ||
    msg.includes("socket") ||
    msg.includes("429") ||
    msg.includes("503") ||
    msg.includes("fetch") ||
    msg.includes("blockhash")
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
} = createTronSecurity({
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


function getRpcList(network = NETWORK) {
  const list = []

  if (network.rpc) {
    list.push(network.rpc)
  }

  if (Array.isArray(network.fallbackRpc)) {
    for (const rpc of network.fallbackRpc) {
      if (rpc && !list.includes(rpc)) {
        list.push(rpc)
      }
    }
  }

  return list
}

function createConnection(rpc, network = NETWORK) {
  const state = getNetworkState(network)
  return new TronWeb({
    fullHost: rpc,
    privateKey: state.privateKey,
    headers: process.env.TRON_PRO_API_KEY
      ? { "TRON-PRO-API-KEY": process.env.TRON_PRO_API_KEY }
      : {}
  })
}

async function refreshConnection(network = NETWORK) {
  const state = getNetworkState(network)
  const oldRpc = state.currentRpc

  for (const rpc of getRpcList(network)) {
    try {
      const test = createConnection(rpc, network)

      await test.trx.getCurrentBlock()

      state.client = test
      state.currentRpc = rpc

      rpcHealth.set(rpc, {
        failed: false,
        updatedAt: now()
      })

      if (oldRpc !== rpc) {
        monitor.notifyRpcSwitch?.(oldRpc, rpc, network.slug)
      }

      return state.client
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

function getConnection(network = NETWORK) {
  return getNetworkState(network).client
}

function getCurrentRpc(network = NETWORK) {
  return getNetworkState(network).currentRpc
}

/* =========================
TX QUEUE
========================= */
function queueTx(network, task) {
  const key = network.slug
  const previous = txQueues.get(key) || Promise.resolve()

  queueSizes.set(key, (queueSizes.get(key) || 0) + 1)

  const next = previous
    .catch(() => undefined)
    .then(task)
    .catch(err => {
      console.error("[QUEUE ERROR]", err)
      throw err
    })

  txQueues.set(key, next)

  next.finally(() => {
    const size = Math.max(0, (queueSizes.get(key) || 1) - 1)

    if (size === 0) {
      queueSizes.delete(key)
    } else {
      queueSizes.set(key, size)
    }

    if (txQueues.get(key) === next) {
      txQueues.delete(key)
    }
  }).catch(() => undefined)

  return next

}

function isQueueActive(network) {
  return (queueSizes.get(network.slug) || 0) > 0
}

/* =========================
SEND TX RETRY
========================= */
async function confirmTransactionPolling(client, txid, timeout = TX_CONFIRM_TIMEOUT) {
  const startedAt = now()

  while (now() - startedAt < timeout) {
    // Solana waits for `confirmed`, not finality. The TRON equivalent for a
    // direct TRX transfer is the FullNode transaction result: once it returns
    // contractRet SUCCESS, the transfer has executed in the current chain.
    const transaction = await client.trx.getTransaction(txid)
    const execution = transaction?.ret?.[0]?.contractRet

    if (execution && execution !== "SUCCESS") {
      throw new Error("TRON transaction failed during confirmation")
    }

    if (execution === "SUCCESS") {
      try {
        return await client.trx.getTransactionInfo(txid)
      } catch (err) {
        // Receipt metadata can arrive after the executed transaction. It is
        // optional for a plain TRX transfer and must not delay the claim.
        return transaction
      }
    }

    await sleep(1500)
  }

  throw new Error("TRON transaction confirmation timeout")
}

function transactionFeeTRX(transactionInfo) {
  if (!Object.prototype.hasOwnProperty.call(transactionInfo || {}, "fee")) {
    return ""
  }

  const fee = Number(transactionInfo.fee)

  if (!Number.isFinite(fee)) {
    return ""
  }

  return (fee / SUN_PER_TRX).toFixed(6).replace(/\.?0+$/, "") || "0"
}

function notifyTransactionSuccess(network, tx, data) {
  // A direct TRX transfer can be confirmed before FullNode publishes an
  // optional `fee` field. Success notification must never wait for that
  // metadata (previously it could wait for TX_CONFIRM_TIMEOUT, e.g. 180s).
  void Promise.resolve()
    .then(() => monitor.notifyTx({ ...data, network: network.slug }))
    .catch(err => {
    console.error("[TRON TX NOTIFY ERROR]", network.slug, tx.txid, err.message)
  })
}

async function sendTxRetry(network, toAddress, amountSun, retries = 3) {
  const state = getNetworkState(network)
  let lastError = null

  for (let i = 0; i < retries; i += 1) {
    try {
      const client = getConnection(network)
      const unsigned = await client.transactionBuilder.sendTrx(
        toAddress,
        amountSun,
        state.address
      )
      const signed = await client.trx.sign(unsigned, state.privateKey)
      const broadcast = await client.trx.sendRawTransaction(signed)
      const txid = broadcast?.txid || signed?.txID

      if (!broadcast?.result || !txid) {
        throw new Error(broadcast?.message || "TRON broadcast rejected")
      }

      return { txid, client }
    } catch (err) {
      lastError = err
      console.error(`[TRON TX RETRY ${i + 1}]`, err.message)
      await refreshConnection(network)
      await sleep(1500)
    }
  }

  throw lastError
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

  const startMonitor =
    require("./services/monitor")

  monitor = startMonitor({
    db,
    networks,
    getConnection,
    getCurrentRpc,
    refreshConnection,
    getWalletAddress: network => getNetworkState(network).address,
    threatScores
  })

} catch (err) {

  console.log(
    "[MONITOR ERROR]",
    err.message
  )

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

    console.error(
      "[WAL ERROR]",
      err.message
    )

  }

}, 30 * 60 * 1000)

/* =========================
AUTO CLEANUP
========================= */
setInterval(() => {

  try {

    const expired =
      now() - 30 * 24 * 60 * 60 * 1000

    db.prepare(
      "DELETE FROM claim_logs WHERE created_at < ?"
    ).run(expired)

    db.prepare(
      "DELETE FROM threat_logs WHERE created_at < ?"
    ).run(expired)

    db.prepare(
      "DELETE FROM asn_logs WHERE created_at < ?"
    ).run(expired)

    db.prepare(
      "DELETE FROM datacenter_provider_logs WHERE created_at < ?"
    ).run(now() - DATACENTER_PROVIDER_WINDOW * 2)

  } catch (err) {

    console.error(
      "[DB CLEANUP ERROR]",
      err.message
    )

  }

}, 12 * 60 * 60 * 1000)

/* =========================
BURST CLEANUP
========================= */
setInterval(() => {

  const current = now()

  for (const [ip, logs] of ipRequests) {

    const filtered =
      logs.filter(
        time => current - time < IP_WINDOW
      )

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

    const filtered =
      records.filter(
        item => current - item.time < ADDRESS_WINDOW
      )

    if (filtered.length) {

      ipAddressMap.set(ip, filtered)

    } else {

      ipAddressMap.delete(ip)

    }

  }

}, 10 * 60 * 1000)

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

    const next =
      Math.max(score - 1, 0)

    if (next <= 0) {

      threatScores.delete(ip)

    } else {

      threatScores.set(ip, next)

    }

  }

}, THREAT_DECAY_MS)

/* =========================
RPC KEEPALIVE
========================= */
setInterval(async () => {
  for (const network of Object.values(networks)) {
    try {
      await getConnection(network).trx.getCurrentBlock()
    } catch (err) {
      console.error("[RPC KEEPALIVE ERROR]", network.slug, err.message)
      try {
        await refreshConnection(network)
      } catch (refreshErr) {
        console.error("[RPC REFRESH ERROR]", network.slug, refreshErr.message)
      }
    }
  }
}, 2 * 60 * 1000)

/* =========================
CONFIG API
========================= */
app.get("/api/config", (req, res) => {
  const network = resolveNetwork(req.query.network) || NETWORK

  return ok(res, {
    enable: network.enable,
    network: network.slug,
    name: network.name,
    symbol: network.symbol,
    explorer: network.explorer,
    amount: network.amount,
    networks: Object.values(networks).map(item => ({
      slug: item.slug,
      name: item.name,
      amount: item.amount,
      symbol: item.symbol,
      enabled: item.enable === 1
    }))
  })

})

/* =========================
STATS API
========================= */
app.get("/api/stats", (req, res) => {
  const network = resolveNetwork(req.query.network) || NETWORK

  const total = db.prepare(`
    SELECT COUNT(*) as total
    FROM claim_logs
    WHERE network = ? AND status = 'success'
  `).get(network.slug)

  const distributed = db.prepare(`
    SELECT SUM(amount) as total
    FROM claim_logs
    WHERE network = ? AND status = 'success'
  `).get(network.slug)

  const avg = db.prepare(`
    SELECT AVG(response_time) as avg
    FROM claim_logs
    WHERE network = ? AND status = 'success'
  `).get(network.slug)

  return ok(res, {
    claims: total?.total || 0,
    amount: Number(distributed?.total || 0).toFixed(2),
    avgLatency: Math.round(avg?.avg || 0),
    network: network.slug,
    symbol: network.symbol
  })

})

/* =========================
STATUS API
========================= */
app.get("/api/status", async (req, res) => {
  const network = resolveNetwork(req.query.network) || NETWORK

  try {

    const startedAt = now()

    const conn = getConnection(network)

    const block = await conn.trx.getCurrentBlock()

    const balance = await conn.trx.getBalance(getNetworkState(network).address)

    const trxBalance = Number(balance || 0) / SUN_PER_TRX

    const avg = db.prepare(`
      SELECT AVG(response_time) AS avg
      FROM (
        SELECT response_time
        FROM claim_logs
        WHERE status = 'success' AND network = ?
        ORDER BY created_at DESC
        LIMIT 100
      )
    `).get(network.slug)

    const avgResponseMs =
      Math.round(
        Number(avg?.avg || 0)
      )

    return ok(res, {
      online: network.enable === 1,
      avgResponseMs,
      rpc: getCurrentRpc(network),
      latency: now() - startedAt,
      block: block?.block_header?.raw_data?.number || null,
      balance: trxBalance.toFixed(4),
      available: balance >= Math.round(Number(network.amount) * SUN_PER_TRX),
      network: network.slug,
      symbol: network.symbol,
      queue: isQueueActive(network)
    })

  } catch (err) {

    monitor.notifyError(err, network.slug)

    return ok(res, {
      online: network.enable === 1,
      avgResponseMs: 0,
      rpc: getCurrentRpc(network),
      balance: "0.0000",
      available: false,
      network: network.slug,
      symbol: network.symbol,
      queue: isQueueActive(network),
      message:
        "Network status is temporarily unavailable."
    })

  }

})

/* =========================
HEALTH API
========================= */
app.get("/health", async (req, res) => {
  const network = resolveNetwork(req.query.network) || NETWORK

  try {

    const startedAt = now()

    const conn = getConnection(network)

    const block = await conn.trx.getCurrentBlock()

    const balance = await conn.trx.getBalance(getNetworkState(network).address)

    return ok(res, {
      network: network.slug,
      rpc: getCurrentRpc(network),
      latency: now() - startedAt,
      block: block?.block_header?.raw_data?.number || null,
      balance: (Number(balance || 0) / SUN_PER_TRX).toFixed(4),
      symbol: network.symbol
    })

  } catch (err) {

    monitor.notifyError(err, network.slug)

    return fail(res, "RPC unhealthy", 500)

  }

})

/* =========================
REQUEST API
========================= */
app.post("/api/request", async (req, res) => {

  const startedAt = now()
  const network = resolveNetwork(req.body?.network)
  let requestStage = "network-resolution"

  if (!network) {
    return fail(res, "Unsupported TRON testnet", 400)
  }

  try {
    requestStage = "shared-security"
    const runClaimSecurity = createClaimSecurityRunner({
      engine: network.slug,
      persistentState: getPersistentSecurityState(network.slug),
      config: {
        shieldState, enabled: network.enable, cooldown: COOLDOWN, maxClaims: MAX_CLAIMS,
        ipDailyLimit: IP_DAILY_LIMIT, unknownProviderDailyLimit: UNKNOWN_PROVIDER_DAILY_LIMIT,
        unknownProviderBurstLimit: UNKNOWN_PROVIDER_BURST_LIMIT, maxBurst: MAX_BURST,
        ipWindowMs: IP_WINDOW, providerLimit: DATACENTER_PROVIDER_LIMIT,
        datacenterWindowMs: DATACENTER_PROVIDER_WINDOW, clusterWalletLimit: ATTACK_CLUSTER_WALLET_LIMIT,
        clusterIPLimit: ATTACK_CLUSTER_IP_LIMIT, shieldModeMs: SHIELD_MODE_MS,
        datacenterDelayMs: DATACENTER_REQUEST_DELAY_MS, multiWalletWarningDelayMs: MULTI_WALLET_WARNING_DELAY_MS,
        threatDelayScore: THREAT_DELAY_SCORE, threatDelayMs: THREAT_DELAY_MS, threatBlockScore: THREAT_BLOCK_SCORE,
        threatDecayMs: THREAT_DECAY_MS, walletLockTtlMs: ADDRESS_LOCK_TTL
      },
      helpers: {
        normalizeIP, getIPIntel, getDatacenterProviderKey, logThreat, addThreatScore,
        getThreatScore, trackAttackCluster, canNotifyDatacenter, trackIPAddresses,
        // TRON keeps two testnets in one process. Its chain adapter therefore
        // needs the complete network configuration, not only its slug.
        // Passing the slug made `trackASN` read `.slug` from a string and
        // write NULL to the required `asn_logs.network` column. The exception
        // was caught by the generic request handler before any transaction
        // was broadcast, which is why Shasta showed a generic failure.
        getIPLevel, verifyHCaptcha, trackASN: (asn, address) => trackASN(network, asn, address),
        lockWallet, ipRequests
      },
      getMonitor: () => ({
        notifyThreat: data => monitor.notifyThreat({ ...data, network: network.slug }),
        notifyAbuse: (ip, reason, count) => monitor.notifyAbuse(ip, reason, count, network.slug)
      }),
      isVerified,
      validateAddress: address => TronWeb.isAddress(address),
      getClaim: address => stmtGetClaim.get(network.slug, address),
      getIPLog: (ip, day) => stmtGetIPLog.get(network.slug, ip, day),
      getProviderCount: key => Number(stmtCountDatacenterProviderLog.get(network.slug, key, now() - DATACENTER_PROVIDER_WINDOW)?.total || 0),
      notifyProviderLimit: data => notifyProviderLimit({ ...data, network: network.slug }),
      now, todayUTC, sleep
    })
    const securityResult = await runClaimSecurity(req)
    if (securityResult.blocked) return fail(res, securityResult.error, securityResult.statusCode, securityResult.extra)

    const {
      rawIP, ip, address, userAgent, intel, datacenterProvider,
      datacenterLimitKey, ipData, claim, current, today,
      isUnknownProvider, isUnknownBurst, releaseClaimLocks
    } = securityResult
    const clientHints = getClientHints(req.headers)

    try {

      /* =========================
      BALANCE CHECK
      ========================= */
      requestStage = "balance-check"
      const conn = getConnection(network)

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

      const claimSun = Math.round(Number(network.amount) * SUN_PER_TRX)
      const miniSun = Math.floor(claimSun / MINI_REWARD_DIVISOR)

      const rewardSun =
        isSuspiciousProvider
          ? (
              miniSun > 0
                ? miniSun
                : 1
            )
          : claimSun

      const claimAmount =
        rewardSun / SUN_PER_TRX

      const balance = await conn.trx.getBalance(getNetworkState(network).address)

      const trxBalance = Number(balance || 0) / SUN_PER_TRX

      const minimumReserveSun = Math.round(MINIMUM_RESERVE * SUN_PER_TRX)

      const requiredSun = rewardSun + minimumReserveSun

      if (trxBalance < MINIMUM_RESERVE) {

        monitor.notifyLowBalance(
          trxBalance,
          network.slug
        )

      }

      if (Number(balance || 0) < requiredSun) {

        return fail(
          res,
          "Faucet is busy. Please try again later."
        )

      }

      /* =========================
      SEND TX
      ========================= */
      requestStage = "broadcast"
      const tx =
        await queueTx(network, () =>
          sendTxRetry(network, address, rewardSun)
        )
      console.info("[TRON TX ACCEPTED]", {
        network: network.slug,
        txid: tx.txid
      })

      requestStage = "confirmation"
      const confirmation = await confirmTransactionPolling(
        tx.client,
        tx.txid
      )

      const signature =
        tx.txid

      const responseTime =
        now() - startedAt

      /* =========================
      SAVE CLAIM
      ========================= */
      requestStage = "claim-recording"
      stmtUpsertClaim.run(
        network.slug,
        address,
        claim.count + 1,
        now(),
        today
      )

      if (!intel.isDatacenter) {

        stmtUpsertIPLog.run(
          network.slug,
          ip,
          ipData.count + 1,
          today
        )

      }

      if (intel.isDatacenter) {

        stmtInsertDatacenterProviderLog.run(
          network.slug,
          datacenterLimitKey,
          signature,
          now()
        )

      }

      stmtInsertClaimLog.run(
        network.slug,
        address,
        ip,
        rawIP,
        signature,
        claimAmount,
        getCurrentRpc(network),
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
        network: network.slug,
        networkName: network.name
      })

      /* =========================
      MONITOR SUCCESS
      ========================= */
      notifyTransactionSuccess(network, tx, {
        wallet: address,
        ip,
        rawIP,
        userAgent,
        clientHints,
        amount: claimAmount,
        balance: trxBalance,
        signature,
        // Use receipt data already obtained during confirmation. If it does
        // not expose a fee, Telegram shows "-" immediately rather than
        // delaying a confirmed claim while polling an optional field.
        gasFee: transactionFeeTRX(confirmation),
        responseTime,
        rpc: getCurrentRpc(network),
        network: network.slug,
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
      requestStage = "claim-finalization"
      return ok(res, {
        hash: signature,
        responseTime,
        rpc: getCurrentRpc(network),
        explorer:
          `${network.explorer}/#/transaction/${signature}`,
        cooldown:
          Math.ceil(COOLDOWN / 60000),
        cooldownMs: COOLDOWN,
        nextClaimAt:
          now() + COOLDOWN
      })

    } finally {

      releaseClaimLocks()

    }

  } catch (err) {

    console.error("[TRON REQUEST ERROR]", {
      network: network.slug,
      stage: requestStage,
      message: err?.message || String(err)
    })

    monitor.notifyError(err, network.slug)

    return fail(
      res,
      publicErrorMessage(err),
      500
    )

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

  if (shuttingDown) {
    return
  }

  shuttingDown = true

  console.log(`[SHUTDOWN] ${signal}`)

  try {

    db.pragma("wal_checkpoint(TRUNCATE)")

    db.close()

  } catch (err) {

    console.error(
      "[SHUTDOWN ERROR]",
      err
    )

  }

  process.exit(0)
}

process.on(
  "SIGINT",
  () => shutdown("SIGINT")
)

process.on(
  "SIGTERM",
  () => shutdown("SIGTERM")
)

/* =========================
START
========================= */
app.listen(PORT, () => {

  console.log(
    `${NETWORK.name} Faucet V2 running on ${PORT}`
  )

  monitor.notifyServerOnline?.({
    port: PORT,
    rpc: getCurrentRpc(NETWORK),
    wallet: getNetworkState(NETWORK).address
  })

})
