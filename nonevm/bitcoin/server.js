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
BITCOIN IMPORT
========================= */
const { btcToSats, createBitcoinService, satsToBtc } = require("./services/bitcoin")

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
const NETWORK = networks.bitcoin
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
  engine: "bitcoin",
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
// faucet.zalalena.com/bitcoin/* path without a second Node process.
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
  "BITCOIN_PRIVATE_KEY",
  "BITCOIN_RPC_URL",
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
const PORT = Number(process.env.PORT || 3023)
const CLAIM_AMOUNT = NETWORK.amount
const CLAIM_SATS = btcToSats(CLAIM_AMOUNT)
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const MINIMUM_RESERVE = process.env.MINIMUM_RESERVE_BTC || "0.0001"
const MINIMUM_RESERVE_SATS = btcToSats(MINIMUM_RESERVE)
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
let currentRpc = String(NETWORK.rpc || "").trim()
let bitcoin = null
let walletAddress = ""

/* =========================
DATABASE
========================= */
const dataDir = path.join(__dirname, "data")
fs.mkdirSync(dataDir, { recursive: true })

const db = new Database(path.join(dataDir, "bitcoin-testnet4-faucet.db"))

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

CREATE TABLE IF NOT EXISTS payout_utxo_locks (
  txid TEXT NOT NULL,
  vout INTEGER NOT NULL,
  status TEXT NOT NULL,
  broadcast_txid TEXT,
  reserved_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  error TEXT,
  PRIMARY KEY(txid, vout),
  CHECK(status IN ('reserved', 'broadcast', 'released'))
);

CREATE TABLE IF NOT EXISTS faucet_utxos (
  txid TEXT NOT NULL,
  vout INTEGER NOT NULL,
  sats TEXT NOT NULL,
  confirmations INTEGER NOT NULL,
  status TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  PRIMARY KEY(txid, vout),
  CHECK(status IN ('available', 'spent_or_pending'))
);

CREATE TABLE IF NOT EXISTS wallet_balance_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  balance_sats TEXT NOT NULL,
  confirmed_utxo_count INTEGER NOT NULL,
  source TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS payout_transactions (
  txid TEXT PRIMARY KEY,
  recipient TEXT NOT NULL,
  amount_sats TEXT NOT NULL,
  fee_sats TEXT NOT NULL,
  change_sats TEXT NOT NULL,
  fee_rate_sat_vb INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  CHECK(status IN ('pending', 'confirmed'))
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
  tx_fee TEXT,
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
CREATE INDEX IF NOT EXISTS idx_payout_utxo_locks_status
ON payout_utxo_locks(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_faucet_utxos_status
ON faucet_utxos(status, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_payout_transactions_status
ON payout_transactions(status, created_at);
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
safeAlter("ALTER TABLE claim_logs ADD COLUMN tx_fee TEXT")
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
const stmtReservePayoutUtxo = db.prepare(`
  INSERT INTO payout_utxo_locks(txid, vout, status, broadcast_txid, reserved_at, updated_at, error)
  VALUES(?, ?, 'reserved', NULL, ?, ?, NULL)
  ON CONFLICT(txid, vout) DO UPDATE SET
    status = 'reserved', broadcast_txid = NULL, reserved_at = excluded.reserved_at,
    updated_at = excluded.updated_at, error = NULL
  WHERE payout_utxo_locks.status = 'released'
`)
const stmtMarkPayoutUtxosBroadcast = db.prepare(`
  UPDATE payout_utxo_locks
  SET status = 'broadcast', broadcast_txid = ?, updated_at = ?, error = NULL
  WHERE txid = ? AND vout = ?
`)
const stmtReleasePayoutUtxo = db.prepare(`
  UPDATE payout_utxo_locks
  SET status = 'released', updated_at = ?, error = ?
  WHERE txid = ? AND vout = ?
`)
const stmtPendingPayoutUtxos = db.prepare(`
  SELECT txid, vout, status FROM payout_utxo_locks WHERE status = 'reserved'
`)
const stmtActivePayoutUtxos = db.prepare(`
  SELECT txid, vout FROM payout_utxo_locks WHERE status IN ('reserved', 'broadcast')
`)
const stmtUpsertFaucetUtxo = db.prepare(`
  INSERT INTO faucet_utxos(txid, vout, sats, confirmations, status, first_seen_at, last_seen_at)
  VALUES(?, ?, ?, ?, 'available', ?, ?)
  ON CONFLICT(txid, vout) DO UPDATE SET
    sats = excluded.sats, confirmations = excluded.confirmations,
    status = 'available', last_seen_at = excluded.last_seen_at
`)
const stmtMarkMissingFaucetUtxos = db.prepare(`
  UPDATE faucet_utxos SET status = 'spent_or_pending' WHERE last_seen_at < ?
`)
const stmtInsertBalanceSnapshot = db.prepare(`
  INSERT INTO wallet_balance_snapshots(balance_sats, confirmed_utxo_count, source, created_at)
  VALUES(?, ?, ?, ?)
`)
const stmtInsertPayoutTransaction = db.prepare(`
  INSERT OR IGNORE INTO payout_transactions(
    txid, recipient, amount_sats, fee_sats, change_sats, fee_rate_sat_vb, status, created_at
  ) VALUES(?, ?, ?, ?, ?, ?, 'pending', ?)
`)
const stmtConfirmPayoutTransaction = db.prepare(`
  UPDATE payout_transactions SET status = 'confirmed', confirmed_at = ? WHERE txid = ?
`)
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
    tx_fee,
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
const stmtUpdateClaimLogStatus = db.prepare(`
  UPDATE claim_logs
  SET status = ?
  WHERE signature = ?
`)
const stmtPendingClaimLogs = db.prepare(`
  SELECT * FROM claim_logs WHERE status = 'pending' AND signature IS NOT NULL
`)

function recordObservedUtxos(utxos) {
  const observedAt = now()
  const balance = utxos.reduce((total, utxo) => total + BigInt(utxo.sats), 0n)
  const save = db.transaction(items => {
    for (const utxo of items) {
      stmtUpsertFaucetUtxo.run(utxo.txid, utxo.vout, String(utxo.sats), utxo.confirmations, observedAt, observedAt)
    }
    stmtMarkMissingFaucetUtxos.run(observedAt)
    stmtInsertBalanceSnapshot.run(String(balance), items.length, 'utxo-api', observedAt)
  })
  save(utxos)
}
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
SHARED CLAIM SECURITY
========================= */
const runClaimSecurity = createClaimSecurityRunner({
  engine: "bitcoin",
  persistentState: createPersistentSecurityState({ db, engine: "bitcoin" }),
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
  validateAddress: isValidBitcoinTestnet4Address,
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
    msg.includes("utxo") ||
    msg.includes("provider")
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

  return "UNKNOWN_ERROR"
}

/* =========================
BITCOIN TESTNET4 RPC HEALTH
========================= */
async function refreshConnection() {
  if (!bitcoin) throw new Error("Bitcoin service is not initialized")

  try {
    await bitcoin.checkProvider()
    currentRpc = bitcoin.currentRpc
    rpcHealth.set(currentRpc, { failed: false, updatedAt: now() })
    return bitcoin
  } catch (err) {
    rpcHealth.set(currentRpc, {
      failed: true,
      updatedAt: now(),
      error: err.message
    })
    throw err
  }
}

function getConnection() {
  if (!bitcoin) throw new Error("Bitcoin service is not initialized")
  return bitcoin
}

function getCurrentRpc() {
  return bitcoin?.currentRpc || currentRpc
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
BITCOIN ADDRESS AND TRANSACTION
========================= */
async function isValidBitcoinTestnet4Address(address) {
  return !!(await getConnection().validateAddress(address))
}

async function sendTxRetry(toAddress, sats = CLAIM_SATS, retries = 3) {
  let lastError = null

  for (let i = 0; i < retries; i += 1) {
    try {
      return await getConnection().sendBtc({
        address: toAddress,
        sats,
        getLockedOutpoints: () => new Set(
          stmtActivePayoutUtxos.all().map(lock => `${lock.txid}:${lock.vout}`)
        ),
        onReserve: utxos => {
          const current = now()
          const reserve = db.transaction(items => {
            for (const utxo of items) {
              const result = stmtReservePayoutUtxo.run(utxo.txid, utxo.vout, current, current)
              if (result.changes !== 1) throw new Error("Selected Bitcoin UTXO is already locked")
            }
          })
          reserve(utxos)
        },
        onBroadcast: (txid, utxos) => {
          const current = now()
          const mark = db.transaction(items => {
            for (const utxo of items) {
              stmtMarkPayoutUtxosBroadcast.run(txid, current, utxo.txid, utxo.vout)
            }
          })
          mark(utxos)
        },
        onRelease: (utxos, err) => {
          const current = now()
          const message = String(err?.message || "Transaction creation failed").slice(0, 500)
          const release = db.transaction(items => {
            for (const utxo of items) {
              stmtReleasePayoutUtxo.run(current, message, utxo.txid, utxo.vout)
            }
          })
          release(utxos)
        }
      })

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

/* =========================
MONITOR
========================= */
let monitor = {
  notifyTx() {},
  notifyTxBroadcast() {},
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
    getCurrentRpc,
    refreshConnection,
    checkProvider: () => getConnection().checkProvider(),
    getWalletBalanceBtc: async () =>
      satsToBtc(await getConnection().getWalletBalanceSats()),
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
PAYOUT RECOVERY
========================= */
async function recoverReservedUtxos() {
  const reserved = stmtPendingPayoutUtxos.all()
  let unspent

  try {
    unspent = new Set((await getConnection().getWalletUtxos()).map(item => `${item.txid}:${item.vout}`))
  } catch (err) {
    // Never unlock a reservation if the external UTXO indexer is unavailable.
    console.error("[UTXO RECOVERY ERROR]", err.message)
    return
  }

  for (const lock of reserved) {
    if (unspent.has(`${lock.txid}:${lock.vout}`)) {
      stmtReleasePayoutUtxo.run(now(), "Released after startup recovery", lock.txid, lock.vout)
    } else {
      // A missing outpoint may have been broadcast immediately before a
      // restart. Keep it locked instead of risking a double spend.
      stmtMarkPayoutUtxosBroadcast.run("unknown-after-restart", now(), lock.txid, lock.vout)
    }
  }
}

async function reconcilePendingTransactions() {
  if (!bitcoin) return

  for (const row of stmtPendingClaimLogs.all()) {
    try {
      const status = await getConnection().getTransactionStatus(row.signature)
      if (status.confirmed) {
        stmtUpdateClaimLogStatus.run("success", row.signature)
        stmtConfirmPayoutTransaction.run(now(), row.signature)
        homeStats.recordClaim({
          claimedAt: now(),
          network: NETWORK.slug,
          networkName: NETWORK.name
        })
        let balance = ""
        try {
          balance = satsToBtc(await getConnection().getWalletBalanceSats())
        } catch (err) {
          console.error("[CONFIRMED BALANCE ERROR]", err.message)
        }
        monitor.notifyTx({
          wallet: row.wallet,
          ip: row.ip,
          amount: row.amount,
          balance,
          signature: row.signature,
          txFee: row.tx_fee,
          responseTime: row.response_time,
          rpc: row.rpc_used,
          asn: row.asn,
          provider: row.provider,
          country: row.country,
          city: row.city,
          userAgent: row.user_agent,
          rewardType: row.reward_type
        })
      }
    } catch (_) {
      // Keep the pending record; the next interval or a node restart may find it.
    }
  }
}

setInterval(() => {
  reconcilePendingTransactions().catch(err => console.error("[PENDING TX ERROR]", err.message))
}, 30 * 1000)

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
    faucetAddressExplorer: walletAddress
      ? `${NETWORK.explorer}/address/${encodeURIComponent(walletAddress)}`
      : "",
    amount: CLAIM_AMOUNT,
    chain: NETWORK.chain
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
    await getConnection().checkProvider()
    const balanceSats = await getConnection().getWalletBalanceSats()
    const btcBalance = satsToBtc(balanceSats)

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
      chain: NETWORK.chain,
      latency: now() - startedAt,
      balance: btcBalance,
      available: balanceSats >= CLAIM_SATS + MINIMUM_RESERVE_SATS,
      queue: queueActive,
      symbol: NETWORK.symbol,
      faucetAddressExplorer: `${NETWORK.explorer}/address/${encodeURIComponent(walletAddress)}`
    })
  } catch (err) {
    monitor.notifyError(err)

    return ok(res, {
      online: NETWORK.enable === 1,
      avgResponseMs: 0,
      rpc: currentRpc,
      balance: "0.00000000",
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
    await getConnection().checkProvider()
    const balance = satsToBtc(await getConnection().getWalletBalanceSats())

    return ok(res, {
      rpc: currentRpc,
      chain: NETWORK.chain,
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
      const balanceSats = await getConnection().getWalletBalanceSats()
      const btcBalance = satsToBtc(balanceSats)
      const requiredSats = CLAIM_SATS + MINIMUM_RESERVE_SATS

      /* =========================
      CLAIM AMOUNT
      ========================= */
      const rewardType = "normal"
      const claimSats = CLAIM_SATS

      const claimAmount =
        Number(satsToBtc(claimSats))

      /* =========================
      LOW BALANCE
      ========================= */
      if (balanceSats < MINIMUM_RESERVE_SATS) {

        monitor.notifyLowBalance(
          btcBalance
        )

      }

      /* =========================
      BALANCE CHECK
      ========================= */
      if (balanceSats < requiredSats) {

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
          sendTxRetry(address, claimSats)
        )

      const signature = tx.txid
      commitTransactionQuota?.(signature)
      const fee = tx.feeBtc

      // This is separate from the public claim log: it is the durable local
      // ledger for a locally signed, remotely broadcast transaction.
      stmtInsertPayoutTransaction.run(
        signature,
        address,
        String(claimSats),
        String(tx.feeSats),
        String(tx.changeSats),
        tx.feeRateSatVb,
        now()
      )

      const responseTime =
        now() - startedAt

      let reportedBalance = btcBalance
      if (tx.confirmed) {
        try {
          reportedBalance = satsToBtc(await getConnection().getWalletBalanceSats())
        } catch (err) {
          console.error("[CONFIRMED BALANCE ERROR]", err.message)
        }
      }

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
        fee,
        currentRpc,
        intel.asn || "",
        intel.org || "",
        intel.country || "",
        intel.city || "",
        rewardType,
        userAgent,
        JSON.stringify(clientHints),
        tx.confirmed ? "success" : "pending",
        responseTime,
        now()
      )

      if (tx.confirmed) {
        homeStats.recordClaim({
          claimedAt: now(),
          network: NETWORK.slug,
          networkName: NETWORK.name
        })
      }

      if (tx.confirmed) {
        monitor.notifyTx({
          wallet: address,
          ip,
          rawIP,
          userAgent,
          clientHints,
          amount: claimAmount,
          balance: reportedBalance,
          signature,
          txFee: fee,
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
      } else {
        monitor.notifyTxBroadcast({
          wallet: address,
          ip,
          amount: claimAmount,
          signature,
          txFee: fee,
          responseTime,
          rpc: currentRpc,
          asn: intel.asn || "",
          provider: intel.org || "",
          intel,
          datacenterProvider: intel.isDatacenter ? datacenterProvider : "",
          country: intel.country || "",
          city: intel.city || ""
        })
      }

      /* =========================
      SUCCESS RESPONSE
      ========================= */
      return ok(res, {
        hash: signature,
        txid: signature,
        code: tx.confirmed ? "SUCCESS" : "TX_PENDING",
        confirmed: tx.confirmed,
        confirmations: tx.confirmations,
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
async function start() {
  try {
    bitcoin = createBitcoinService({ network: NETWORK, onUtxos: recordObservedUtxos })
    walletAddress = bitcoin.walletAddress
    await refreshConnection()
    await recoverReservedUtxos()
    await reconcilePendingTransactions()

    app.listen(PORT, () => {
      console.log(`${NETWORK.name} Faucet V2 running on ${PORT}`)

      monitor.notifyServerOnline?.({
        port: PORT,
        rpc: currentRpc,
        wallet: walletAddress
      })
    })
  } catch (err) {
    console.error("[INIT ERROR]", err.message)
    process.exit(1)
  }
}

start()
