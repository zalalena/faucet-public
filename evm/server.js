/* =========================
ENV LOAD
========================= */
require("dotenv").config()

/* =========================
CORE IMPORT
========================= */
const path = require("path")

/* =========================
SERVER IMPORT
========================= */
const express = require("express")
const { createPublicAdsRouter } = require("../ads/public")
const cors = require("cors")
const Database = require("better-sqlite3")
const { createAssetHelper } = require("./services/assetVersion")
const { createAssetHelper: createHomeAssetHelper } = require("../home/services/assetVersion")
const { createHomeStats } = require("../home/services/sharedStats")
const {
  getClientHints,
  setClientHintsHeaders,
  createDeviceSecurity
} = require("../home/services/device")

/* =========================
BLOCKCHAIN IMPORT
========================= */
const { ethers } = require("ethers")

/* =========================
VERIFY IMPORT
========================= */
const {
  router: faucetRoutes,
  isVerified,
  setReputationService,
  setGateIPCacheStatement,
  setAssetHelpers
} = require("./routes/faucetRoutes")
const { createCommentsRoutes } = require("./routes/commentsRoutes")

/* =========================
CONFIG IMPORT
========================= */
const networks = require("./config/networks")
const AMOUNT = require("./config/amount")
const DATACENTER_REGEX = require("../home/services/regex")
const ENABLE = require("./config/enable")

/* =========================
MONITOR IMPORT
========================= */
const startMonitor = require("./services/monitor")
const { createDatabase } = require("./services/database")
const { createReputationService } = require("./services/reputation")
const { createBlockchainService } = require("./services/blockchain")
const {
  validateWallet,
  validateUserAgent,
  validateSession,
  validateToken,
  validateRequest,
  publicErrorCode,
  createSecurityService
} = require("./services/security")

/* =========================
FETCH COMPATIBILITY
========================= */
const fetchFn =
  global.fetch ||
  ((...args) =>
    import("node-fetch").then(({ default: fetch }) => fetch(...args)))

/* =========================
APP
========================= */
const app = express()
app.use((req, res, next) => { setClientHintsHeaders(res); next() })
const publicDir = path.join(__dirname, "public")
const homeDir = path.join(__dirname, "..", "home")
const homePublicDir = path.join(homeDir, "public")
const asset = createAssetHelper({ publicDir })
const homeAsset = createHomeAssetHelper({ publicDir: homePublicDir })
const homeStats = createHomeStats({
  Database,
  dataDir: path.join(homeDir, "data")
})
const deviceSecurity = createDeviceSecurity({
  Database,
  dataDir: path.join(homeDir, "data")
})

/* =========================
TRUST PROXY CONFIG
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

function parseList(value = "") {
  return String(value || "")
    .split(",")
    .map(item => item.trim())
    .filter(Boolean)
}

const ALLOWED_ORIGINS =
  parseList(process.env.ALLOWED_ORIGINS)

function isAllowedOrigin(origin = "") {
  if (!ALLOWED_ORIGINS.length) {
    return true
  }

  if (!origin) {
    return true
  }

  return ALLOWED_ORIGINS.includes(origin)
}

app.set("trust proxy", parseTrustProxy(process.env.TRUST_PROXY))

/* =========================
STATIC
========================= */
app.use("/ads", createPublicAdsRouter(express, {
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

app.use(express.static(homePublicDir, {
  setHeaders(res, filePath) {
    const extension = path.extname(filePath).toLowerCase()

    if (!['.js', '.css'].includes(extension)) {
      return
    }

    if (process.env.NODE_ENV === "production") {
      res.setHeader("Cache-Control", "public, max-age=31536000, immutable")
    } else {
      res.setHeader("Cache-Control", "no-cache")
    }
  }
}))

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

/* =========================
MIDDLEWARE
========================= */
app.use(cors({
  origin(origin, callback) {
    if (isAllowedOrigin(origin)) {
      return callback(null, true)
    }

    return callback(null, false)
  },
  methods: ["GET", "POST", "OPTIONS"],
  credentials: true
}))
app.use(express.json({ limit: "100kb" }))

/* =========================
ENV VALIDATION
========================= */
const REQUIRED_ENV = [
  "PRIVATE_KEY",
  "TURNSTILE_SECRET",
  "HCAPTCHA_SITEKEY",
  "HCAPTCHA_SECRET_KEY"
]

for (const key of REQUIRED_ENV) {
  if (!process.env[key]) {
    console.error(`[INIT ERROR] ${key} missing`)
    process.exit(1)
  }
}

/* =========================
LIMIT CONFIG
========================= */
const MAX_CLAIMS = Number(process.env.MAX_CLAIMS || 10)
const COOLDOWN = Number(process.env.CLAIM_COOLDOWN_MS || 60 * 60 * 1000)
const TX_CONFIRMATION_TIMEOUT_MS = Math.max(
  60 * 1000,
  Number(process.env.TX_CONFIRMATION_TIMEOUT_MS || 3 * 60 * 1000)
)
const IP_DAILY_LIMIT = Number(process.env.IP_DAILY_LIMIT || 8)
const MAX_BURST = Number(process.env.MAX_BURST || 3)
const PROVIDER_DAILY_LIMIT = Number(process.env.PROVIDER_DAILY_LIMIT || 3)
const DATACENTER_PROVIDER_LIMIT = Number(
  process.env.DATACENTER_PROVIDER_LIMIT || PROVIDER_DAILY_LIMIT
)
const MINI_REWARD_DIVISOR = BigInt(process.env.MINI_REWARD_DIVISOR || 1000)
const DAILY_FAUCET_SPEND_LIMIT = Number(
  process.env.DAILY_FAUCET_SPEND_LIMIT || 0
)

/* =========================
WINDOW CONFIG
========================= */
const IP_WINDOW = Number(process.env.IP_WINDOW_MS || 30 * 1000)
const ADDRESS_WINDOW = Number(
  process.env.ADDRESS_WINDOW_MS || 24 * 60 * 60 * 1000
)
const ADDRESS_LOCK_TTL = Number(
  process.env.ADDRESS_LOCK_TTL_MS || TX_CONFIRMATION_TIMEOUT_MS + 30 * 1000
)
const PROVIDER_CACHE_TTL = Number(
  process.env.PROVIDER_CACHE_TTL_MS || 2 * 60 * 1000
)
const DATACENTER_ALERT_TTL = Number(
  process.env.DATACENTER_ALERT_TTL_MS || 6 * 60 * 60 * 1000
)
const THREAT_DECAY_MS = Number(
  process.env.THREAT_DECAY_MS || 30 * 60 * 1000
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
const FINDIP_TOKEN =
  String(process.env.FINDIP_TOKEN || "").trim()
const FINDIP_ENABLED =
  process.env.FINDIP_ENABLED === "1" && !!FINDIP_TOKEN
const FINDIP_TIMEOUT_MS = Math.max(
  500,
  Math.min(Number(process.env.FINDIP_TIMEOUT_MS || 3000), 8000)
)
const FINDIP_RETRY_COUNT = Math.max(
  0,
  Math.min(Math.floor(Number(process.env.FINDIP_RETRY_COUNT || 1)), 2)
)
const FINDIP_RETRY_DELAY_MS = Math.max(
  0,
  Math.min(Number(process.env.FINDIP_RETRY_DELAY_MS || 300), 2000)
)
const FINDIP_VERDICT_CACHE_MS = Math.max(
  60 * 1000,
  Number(process.env.FINDIP_VERDICT_CACHE_MS || 6 * 60 * 60 * 1000)
)
const FINDIP_UNAVAILABLE_ALERT_COOLDOWN_MS = Math.max(
  60 * 1000,
  Number(process.env.FINDIP_UNAVAILABLE_ALERT_COOLDOWN_MS || 10 * 60 * 1000)
)
const FINDIP_PROXY_MINI_REWARD_LIMIT = Math.max(
  1,
  Math.floor(Number(process.env.FINDIP_PROXY_MINI_REWARD_LIMIT || 3))
)
const FINDIP_PROXY_WINDOW_MS = Math.max(
  60 * 1000,
  Number(process.env.FINDIP_PROXY_WINDOW_MS || 24 * 60 * 60 * 1000)
)
const FINDIP_PROXY_BLOCK_MS = Math.max(
  60 * 1000,
  Number(process.env.FINDIP_PROXY_BLOCK_MS || 24 * 60 * 60 * 1000)
)
const DATACENTER_PROVIDER_WINDOW = Number(
  process.env.DATACENTER_PROVIDER_WINDOW_MS || 24 * 60 * 60 * 1000
)
const HISTORICAL_REPUTATION_ENABLED =
  String(process.env.HISTORICAL_REPUTATION_ENABLED ?? "1").trim() === "1"
const HISTORICAL_REPUTATION_TTL = Number(
  process.env.HISTORICAL_REPUTATION_TTL_MS || 48 * 60 * 60 * 1000
)
const HISTORICAL_REPUTATION_LOW_SCORE = Number(
  process.env.HISTORICAL_REPUTATION_LOW_SCORE || 2
)
const HISTORICAL_REPUTATION_MEDIUM_SCORE = Number(
  process.env.HISTORICAL_REPUTATION_MEDIUM_SCORE || 4
)
const HISTORICAL_REPUTATION_HIGH_SCORE = Number(
  process.env.HISTORICAL_REPUTATION_HIGH_SCORE || 8
)
const HISTORICAL_REPUTATION_COOLDOWN = Number(
  process.env.HISTORICAL_REPUTATION_COOLDOWN_MS || 15 * 60 * 1000
)
const HISTORICAL_REPUTATION_RECOVERY = Number(
  process.env.HISTORICAL_REPUTATION_RECOVERY || 1
)
const HISTORICAL_DISTRIBUTED_WINDOW_MS = Number(
  process.env.HISTORICAL_DISTRIBUTED_WINDOW_MS || 60 * 60 * 1000
)
const HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD || 10
)
const HISTORICAL_DISTRIBUTED_IP_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_IP_THRESHOLD || 5
)
const HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD || 5
)
const HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD || 20
)
const HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD || 10
)
const HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD = Number(
  process.env.HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD || 10
)
const HISTORICAL_COUNTRY_BLOCK_SCORE = Number(
  process.env.HISTORICAL_COUNTRY_BLOCK_SCORE || 5
)
const HISTORICAL_COUNTRY_BLOCK_MS = Number(
  process.env.HISTORICAL_COUNTRY_BLOCK_MS || 2 * 60 * 60 * 1000
)

/* =========================
CAMPAIGN CONFIG
========================= */
const FAUCET_STATE = Object.freeze({
  NORMAL: "NORMAL",
  ATTACK: "ATTACK",
  RECOVERY: "RECOVERY"
})

const ATTACK_SCORE_THRESHOLD = Number(
  process.env.ATTACK_SCORE_THRESHOLD || 12
)
const ATTACK_RECOVERY_SCORE_THRESHOLD = Number(
  process.env.ATTACK_RECOVERY_SCORE_THRESHOLD ||
  Math.max(1, Math.floor(ATTACK_SCORE_THRESHOLD / 2))
)
const CAMPAIGN_WINDOW_MS = Number(
  process.env.CAMPAIGN_WINDOW_MS || 60 * 1000
)
const CAMPAIGN_BURST_WINDOW_MS = Number(
  process.env.CAMPAIGN_BURST_WINDOW_MS || 10 * 1000
)
const CAMPAIGN_BURST_LIMIT = Number(
  process.env.CAMPAIGN_BURST_LIMIT || 8
)
const CAMPAIGN_CONCENTRATION_MIN_REQUESTS = Number(
  process.env.CAMPAIGN_CONCENTRATION_MIN_REQUESTS || 5
)
const CAMPAIGN_CONCENTRATION_RATIO = Number(
  process.env.CAMPAIGN_CONCENTRATION_RATIO || 0.7
)
const CAMPAIGN_NEW_WALLET_LIMIT = Number(
  process.env.CAMPAIGN_NEW_WALLET_LIMIT || 5
)
const CAMPAIGN_INTERVAL_LIMIT_MS = Number(
  process.env.CAMPAIGN_INTERVAL_LIMIT_MS || 10 * 1000
)
const CAMPAIGN_INTERVAL_VARIANCE_MS = Number(
  process.env.CAMPAIGN_INTERVAL_VARIANCE_MS || 1500
)
const CAMPAIGN_MIN_CONSISTENT_INTERVALS = Number(
  process.env.CAMPAIGN_MIN_CONSISTENT_INTERVALS || 4
)
const CAMPAIGN_DECAY_INTERVAL_MS = Number(
  process.env.CAMPAIGN_DECAY_INTERVAL_MS || 60 * 1000
)
const ATTACK_STABLE_MS = Number(
  process.env.ATTACK_STABLE_MS || 3 * 60 * 1000
)
const RECOVERY_STABLE_MS = Number(
  process.env.RECOVERY_STABLE_MS || 3 * 60 * 1000
)
const ATTACK_TARGETED_DELAY_MS = Number(
  process.env.ATTACK_TARGETED_DELAY_MS || 5 * 60 * 1000
)
const ATTACK_TARGETED_IP_SCORE = Number(
  process.env.ATTACK_TARGETED_IP_SCORE || 5
)
const CAMPAIGN_NOTIFICATION_COOLDOWN_MS = Number(
  process.env.CAMPAIGN_NOTIFICATION_COOLDOWN_MS || 5 * 60 * 1000
)
const CAMPAIGN_INDICATOR_TTL_MS = Number(
  process.env.CAMPAIGN_INDICATOR_TTL_MS || 60 * 1000
)
const CAMPAIGN_CONFIDENCE_THRESHOLD = Number(
  process.env.CAMPAIGN_CONFIDENCE_THRESHOLD || 70
)
const CAMPAIGN_CONFIDENCE_EMA_ALPHA = Number(
  process.env.CAMPAIGN_CONFIDENCE_EMA_ALPHA || 0.25
)
const CAMPAIGN_CONFIDENCE_DECAY_STEP = Number(
  process.env.CAMPAIGN_CONFIDENCE_DECAY_STEP || 3
)
const CAMPAIGN_ACTIVE_TTL_MS = Number(
  process.env.CAMPAIGN_ACTIVE_TTL_MS || CAMPAIGN_WINDOW_MS * 3
)
/* =========================
ADAPTIVE NETWORK COOLDOWN
========================= */
const NETWORK_ADAPTIVE_COOLDOWN_ENABLED =
  process.env.NETWORK_ADAPTIVE_COOLDOWN_ENABLED === "1"
const NETWORK_ADAPTIVE_WINDOW_MS = Math.max(
  60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_WINDOW_MS || 60 * 60 * 1000)
)
const NETWORK_ADAPTIVE_CLAIM_THRESHOLD = Math.max(
  2,
  Math.floor(Number(process.env.NETWORK_ADAPTIVE_CLAIM_THRESHOLD || 30))
)
const NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT = Math.max(
  2,
  Math.floor(Number(process.env.NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT || 10))
)
const NETWORK_ADAPTIVE_DENSE_INTERVAL_MS = Math.max(
  250,
  Number(process.env.NETWORK_ADAPTIVE_DENSE_INTERVAL_MS || 2 * 1000)
)
const NETWORK_ADAPTIVE_LEVEL_1_MS = Math.max(
  60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_LEVEL_1_MS || 5 * 60 * 1000)
)
const NETWORK_ADAPTIVE_LEVEL_2_MS = Math.max(
  60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_LEVEL_2_MS || 15 * 60 * 1000)
)
const NETWORK_ADAPTIVE_LEVEL_3_MS = Math.max(
  60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_LEVEL_3_MS || 30 * 60 * 1000)
)
const NETWORK_ADAPTIVE_ESCALATION_RESET_MS = Math.max(
  60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_ESCALATION_RESET_MS || 6 * 60 * 60 * 1000)
)
const NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED =
  process.env.NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED === "1"
const NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS = Math.max(
  60 * 60 * 1000,
  Number(process.env.NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS || 24 * 60 * 60 * 1000)
)


/* =========================
DATABASE SERVICE
========================= */
const {
  db,
  stmtGetClaim,
  stmtGetIPLog,
  stmtCountDatacenterProviderLog,
  stmtInsertDatacenterProviderLog,
  stmtUpsertClaim,
  stmtUpsertIPLog,
  stmtInsertThreat,
  stmtUpsertCampaignLog,
  stmtInsertASNLog,
  stmtCountASNLog,
  stmtGetIPCache,
  stmtUpsertIPCache,
  stmtGetNetworkAdaptiveState,
  stmtUpsertNetworkAdaptiveState,
  stmtGetNetworkAdaptiveCountryState,
  stmtUpsertNetworkAdaptiveCountryState,
  stmtGetNetworkAdaptiveCountryBlock,
  stmtUpsertNetworkAdaptiveCountryBlock,
  stmtGetRecentSuccessfulNetworkClaims,
  stmtGetRecentSuccessfulCountryClaims,
  stmtGetProxyIPState,
  stmtUpsertProxyIPState,
  stmtInsertClaimLog,
  stmtUpsertStats,
  stmtGetHistoricalReputation,
  stmtUpsertHistoricalReputation,
  stmtDeleteExpiredHistoricalReputation,
  nextDailySuccessNumber,
  getCampaignLogId,
  cleanupOldLogs,
  cleanupOldASNLogs,
  getAverageResponse,
  getStats,
  getGlobalStats
} = createDatabase(__dirname)

homeStats.seedFromEvm(getGlobalStats())

const stmtGetDailyFaucetSpend = db.prepare(`
  SELECT COALESCE(SUM(amount), 0) AS total
  FROM claim_logs
  WHERE status = 'success'
  AND success_day = ?
`)

/* =========================
UTILS
========================= */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

function now() {
  return Date.now()
}

const WIB_OFFSET_MS = 7 * 60 * 60 * 1000

function todayWIB() {
  return new Date(Date.now() + WIB_OFFSET_MS).toISOString().slice(0, 10)
}

function todayUTC() {
  return todayWIB()
}

function todayCampaignDate() {
  return todayWIB().replace(/-/g, "")
}

/* =========================
ADAPTIVE FRONT GATE REPUTATION
========================= */
const reputationService =
  createReputationService({
    db,
    now,
    notifyRestriction: data =>
      safeNotify("notifyAdaptiveFrontGate", data)
  })

setReputationService(reputationService)
setGateIPCacheStatement(stmtGetIPCache)
setAssetHelpers({
  faucet: asset,
  home: homeAsset
})

function getClaimAmount(network) {
  const amount = AMOUNT[network]

  if (amount === undefined) {
    throw new Error(`Claim amount not configured for network: ${network}`)
  }

  return String(amount)
}

function isDailyFaucetSpendExceeded(today, nextAmount) {
  if (DAILY_FAUCET_SPEND_LIMIT <= 0) {
    return false
  }

  const row =
    stmtGetDailyFaucetSpend.get(today)

  const currentTotal =
    Number(row?.total || 0)

  return currentTotal + Number(nextAmount || 0) > DAILY_FAUCET_SPEND_LIMIT
}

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
BLOCKCHAIN SERVICE
========================= */
const {
  txQueue,
  rpcHealth,
  providerCache,
  queueTx,
  destroyProvider,
  createProvider,
  refreshProvider,
  getWallet,
  getActiveRpc,
  waitTx,
  formatEvmGasFee,
  buildTx,
  sendWithRetry
} = createBlockchainService({
  networks,
  providerCacheTtl: PROVIDER_CACHE_TTL,
  sleep,
  now,
  confirmationTimeoutMs: TX_CONFIRMATION_TIMEOUT_MS
})

/* =========================
ANTI ABUSE SERVICE
========================= */
const {
  addressLocks,
  threatScores,
  getFaucetStateSnapshot,
  getActiveCampaignId,
  analyzeRequest,
  normalizeIP,
  unlockAddress,
  isShieldModeActive,
  recordInvalidSession,
  recordInvalidUserAgent,
  calculateReward,
  verifyClaimCaptcha,
  checkPostCaptchaAccess,
  recordProviderLimitIfNeeded,
  recordSuccessfulResidentialClaim,
  isDatacenterPolicyActive,
  checkAdaptiveNetworkCooldown,
  recordSuccessfulNetworkClaim,
  recordSuccessfulFindIPProxyClaim
} = createSecurityService({
  config: {
    ADDRESS_LOCK_TTL,
    ADDRESS_WINDOW,
    IP_WINDOW,
    MAX_BURST,
    DATACENTER_ALERT_TTL,
    THREAT_DECAY_MS,
    IP_INTEL_CACHE_TTL,
    IP_INTEL_SQLITE_TTL,
    IP_INTEL_PROVIDER_TIMEOUT,
    IP_INTEL_FAILURE_LIMIT,
    IP_INTEL_PROVIDER_COOLDOWN,
    IPINFO_TOKEN,
    FINDIP_TOKEN,
    FINDIP_ENABLED,
    FINDIP_TIMEOUT_MS,
    FINDIP_RETRY_COUNT,
    FINDIP_RETRY_DELAY_MS,
    FINDIP_VERDICT_CACHE_MS,
    FINDIP_UNAVAILABLE_ALERT_COOLDOWN_MS,
    FINDIP_PROXY_MINI_REWARD_LIMIT,
    FINDIP_PROXY_WINDOW_MS,
    FINDIP_PROXY_BLOCK_MS,
    DATACENTER_PROVIDER_WINDOW,
    DATACENTER_PROVIDER_LIMIT,
    MINI_REWARD_DIVISOR,
    HISTORICAL_REPUTATION_ENABLED,
    HISTORICAL_REPUTATION_TTL,
    HISTORICAL_REPUTATION_LOW_SCORE,
    HISTORICAL_REPUTATION_MEDIUM_SCORE,
    HISTORICAL_REPUTATION_HIGH_SCORE,
    HISTORICAL_REPUTATION_COOLDOWN,
    HISTORICAL_REPUTATION_RECOVERY,
    HISTORICAL_DISTRIBUTED_WINDOW_MS,
    HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD,
    HISTORICAL_DISTRIBUTED_IP_THRESHOLD,
    HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD,
    HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD,
    HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD,
    HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD,
    HISTORICAL_COUNTRY_BLOCK_SCORE,
    HISTORICAL_COUNTRY_BLOCK_MS,
    FAUCET_STATE,
    ATTACK_SCORE_THRESHOLD,
    ATTACK_RECOVERY_SCORE_THRESHOLD,
    CAMPAIGN_WINDOW_MS,
    CAMPAIGN_BURST_WINDOW_MS,
    CAMPAIGN_BURST_LIMIT,
    CAMPAIGN_CONCENTRATION_MIN_REQUESTS,
    CAMPAIGN_CONCENTRATION_RATIO,
    CAMPAIGN_NEW_WALLET_LIMIT,
    CAMPAIGN_INTERVAL_LIMIT_MS,
    CAMPAIGN_INTERVAL_VARIANCE_MS,
    CAMPAIGN_MIN_CONSISTENT_INTERVALS,
    CAMPAIGN_DECAY_INTERVAL_MS,
    ATTACK_STABLE_MS,
    RECOVERY_STABLE_MS,
    ATTACK_TARGETED_DELAY_MS,
    ATTACK_TARGETED_IP_SCORE,
    CAMPAIGN_NOTIFICATION_COOLDOWN_MS,
    CAMPAIGN_INDICATOR_TTL_MS,
    CAMPAIGN_CONFIDENCE_THRESHOLD,
    CAMPAIGN_CONFIDENCE_EMA_ALPHA,
    CAMPAIGN_CONFIDENCE_DECAY_STEP,
    NETWORK_ADAPTIVE_COOLDOWN_ENABLED,
    NETWORK_ADAPTIVE_WINDOW_MS,
    NETWORK_ADAPTIVE_CLAIM_THRESHOLD,
    NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT,
    NETWORK_ADAPTIVE_DENSE_INTERVAL_MS,
    NETWORK_ADAPTIVE_LEVEL_1_MS,
    NETWORK_ADAPTIVE_LEVEL_2_MS,
    NETWORK_ADAPTIVE_LEVEL_3_MS,
    NETWORK_ADAPTIVE_ESCALATION_RESET_MS,
    NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED,
    NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS,
    CAMPAIGN_ACTIVE_TTL_MS
  },
  statements: {
    stmtCountDatacenterProviderLog,
    stmtInsertThreat,
    stmtUpsertCampaignLog,
    stmtInsertASNLog,
    stmtCountASNLog,
    stmtGetIPCache,
    stmtUpsertIPCache,
    stmtGetProxyIPState,
    stmtUpsertProxyIPState,
    stmtGetHistoricalReputation,
    stmtGetNetworkAdaptiveState,
    stmtUpsertNetworkAdaptiveState,
    stmtGetNetworkAdaptiveCountryState,
    stmtUpsertNetworkAdaptiveCountryState,
    stmtGetNetworkAdaptiveCountryBlock,
    stmtUpsertNetworkAdaptiveCountryBlock,
    stmtGetRecentSuccessfulNetworkClaims,
    stmtGetRecentSuccessfulCountryClaims,
    stmtUpsertHistoricalReputation,
    stmtDeleteExpiredHistoricalReputation,
    getCampaignLogId
  },
  fetchFn,
  datacenterRegex: DATACENTER_REGEX,
  sleep,
  now,
  todayUTC,
  todayCampaignDate,
  reputation: reputationService,
  getMonitor: () => monitor
})

/* =========================
SAFE MONITOR NOTIFY
========================= */
function safeNotify(method, ...args) {
  try {
    if (typeof monitor?.[method] === "function") {
      monitor[method](...args)
    }
  } catch (err) {
    console.error(`[MONITOR ${method} ERROR]`, err)
  }
}

/* =========================
START MONITOR
========================= */
let monitor = {
  notifyTx() {},
  notifyLowBalance() {},
  notifyError() {},
  notifyAbuse() {},
  notifyThreat() {},
  notifyAdaptiveFrontGate() {},
  notifyProviderLimit() {},
  notifyFaucetState() {},
  notifyHistoricalReputation() {}
}

try {
  monitor = startMonitor({
    db,
    networks,
    getWallet,
    createProvider,
    refreshProvider,
    providerCache,
    rpcHealth,
    txQueue,
    threatScores
  })
} catch (err) {
  console.error("[MONITOR START ERROR]", err.message)
}

/* =========================
AUTO WAL CHECKPOINT
========================= */
setInterval(() => {
  try {
    db.pragma("wal_checkpoint(TRUNCATE)")
  } catch (err) {
    console.error("[WAL ERROR]", err)
  }
}, 30 * 60 * 1000)

/* =========================
AUTO CLEANUP
========================= */
setInterval(() => {
  try {
    const expired = now() - 30 * 24 * 60 * 60 * 1000

    cleanupOldLogs({
      expired,
      datacenterExpired: now() - DATACENTER_PROVIDER_WINDOW * 2,
      ipCacheExpired: now() - IP_INTEL_SQLITE_TTL * 2,
      reputationExpired: now(),
      adaptiveExpired: now()
    })

    console.log("[DB CLEANUP DONE]")
  } catch (err) {
    console.error("[DB CLEANUP ERROR]", err)
  }
}, 12 * 60 * 60 * 1000)

/* =========================
ASN CLEANUP
========================= */
setInterval(() => {
  try {
    const expired =
      now() -
      (
        2 *
        24 *
        60 *
        60 *
        1000
      )

    cleanupOldASNLogs(expired)
  } catch (err) {
    console.error(
      "[ASN CLEANUP ERROR]",
      err
    )
  }
}, 24 * 60 * 60 * 1000)

/* =========================
ROUTER
========================= */
const router = express.Router()

/* =========================
GLOBAL STATS ROUTE
========================= */
const GLOBAL_STATS_CACHE_TTL = 15 * 1000
let globalStatsCache = {
  expiresAt: 0,
  data: null
}

app.get("/api/stats", (req, res) => {
  try {
    if (globalStatsCache.data && globalStatsCache.expiresAt > now()) {
      return res.json(globalStatsCache.data)
    }

    const data = homeStats.getStats()

    globalStatsCache = {
      expiresAt: now() + GLOBAL_STATS_CACHE_TTL,
      data
    }

    return res.json(data)
  } catch (err) {
    console.error("[GLOBAL STATS ERROR]", err)
    return res.status(500).json({
      error: "STATS_UNAVAILABLE"
    })
  }
})

/* =========================
HEALTH CHECK
========================= */
router.get("/health", async (req, res) => {
  try {
    const config = networks[req.network]
    const provider = await createProvider(config)
    const block = await provider.getBlockNumber()
    const cacheKey = config.slug || config.name
    const cache = providerCache.get(cacheKey)

    return ok(res, {
      network: req.network,
      block,
      cached: !!cache,
      rpc: cache?.rpc || null,
      queue: txQueue.has(req.network),
      locks: addressLocks.size,
      faucetState: getFaucetStateSnapshot()
    })
  } catch (err) {
    console.error("[HEALTH ERROR]", err)
    return fail(res, "UNKNOWN_ERROR", 500)
  }
})

/* =========================
CONFIG ROUTE
========================= */
router.get("/config", (req, res) => {
  const config = networks[req.network]

  if (!config) {
    return fail(res, "NETWORK_DISABLED", 404)
  }

  return ok(res, {
    name: config.name,
    symbol: config.symbol,
    amount: getClaimAmount(req.network),
    explorer: config.explorer || "",
    enabled: (ENABLE[req.network] ?? 1) === 1
  })
})

/* =========================
STATS ROUTE
========================= */
router.get("/stats", (req, res) => {
  const row = getStats(req.network)
  const config = networks[req.network]

  return ok(res, {
    claims: row ? row.totalClaims : 0,
    amount: Number(row ? row.totalETH : 0).toFixed(2),
    symbol: config.symbol,
    name: config.name
  })
})

/* =========================
STATUS ROUTE
========================= */
router.get("/status", async (req, res) => {
  const config = networks[req.network]
  const amount = getClaimAmount(req.network)
  const enabled = (ENABLE[req.network] ?? 1)
  const avg = getAverageResponse(req.network)
  const avgResponseMs =
    Math.round(
      Number(avg?.avg || 0)
    )

  try {
    const provider = await createProvider(config)
    const wallet = new ethers.Wallet(process.env.PRIVATE_KEY, provider)
    const balance = await provider.getBalance(wallet.address)
    const balanceNumber = Number(ethers.formatEther(balance))
    const required = ethers.parseEther(amount) * 2n

    return ok(res, {
      network: req.network,
      name: config.name,
      symbol: config.symbol,
      amount,
      balance: balanceNumber.toFixed(6),

      available:
        balance >= required,

      enabled:
        enabled,

      queue:
        txQueue.has(req.network),

      rpc:
        getActiveRpc(req.network),

      avgResponseMs,
      faucetState: getFaucetStateSnapshot()
    })
  } catch (err) {
    console.error("[STATUS ERROR]", err)

    return ok(res, {
      network: req.network,
      name: config.name,
      symbol: config.symbol,
      amount,
      balance: "0.000000",
      available: false,
      enabled,
      queue: txQueue.has(req.network),
      rpc: getActiveRpc(req.network),
      avgResponseMs,
      faucetState: getFaucetStateSnapshot(),
      code: "RPC_STATUS_UNAVAILABLE"
    })
  }
})

/* =========================
REQUEST ROUTE
========================= */
router.post("/request", async (req, res) => {
  let captchaTimeout = null

  try {

    /* =========================
    SHIELD MODE
    ========================= */
    if (isShieldModeActive()) {
      return fail(
        res,
        "FAUCET_BUSY"
      )
    }

    /* =========================
    VERIFY SESSION
    ========================= */
    if (!validateSession(req, isVerified)) {
      const sessionFailure =
        await recordInvalidSession(req)

      return fail(
        res,
        sessionFailure.code,
        sessionFailure.statusCode
      )

    }

    const startedAt = now()
    const network = req.network
    const config = networks[network]

    /* =========================
    NETWORK ENABLE
    ========================= */
    if ((ENABLE[network] ?? 1) !== 1) {
      return fail(
        res,
        "NETWORK_DISABLED"
      )
    }

    if (!validateRequest(req)) {
      return fail(
        res,
        "VERIFY_AGAIN",
        403
      )
    }

    const rawIP = req.ip
    const ip = normalizeIP(rawIP)
    const inputAddress = String(req.body.address || "").trim()
    const token = req.body.token
    const userAgent = req.headers["user-agent"] || ""
    const clientHints = getClientHints(req.headers)

    /* =========================
    VALIDATE ADDRESS
    ========================= */
    if (!validateWallet(inputAddress, ethers.isAddress)) {
      return fail(res, "INVALID_ADDRESS")
    }

    const adaptiveNetworkCooldown =
      checkAdaptiveNetworkCooldown(network)

    if (adaptiveNetworkCooldown.blocked) {
      return fail(
        res,
        adaptiveNetworkCooldown.code,
        adaptiveNetworkCooldown.statusCode || 200,
        adaptiveNetworkCooldown.extra || {}
      )
    }

    /* CAPTCHA REQUIRED */
    if (!validateToken(token)) {
      return fail(res, "CAPTCHA_REQUIRED")
    }

    const address = ethers.getAddress(inputAddress).toLowerCase()

    /* =========================
    USER AGENT FILTER
    ========================= */
    if (
      !validateUserAgent(userAgent)
    ) {
      const userAgentFailure =
        recordInvalidUserAgent({
          ip,
          network,
          userAgent
        })

      return fail(res, userAgentFailure.code)
    }

    const deviceDecision = deviceSecurity.check({
      userAgent,
      clientHints,
      ip,
      network
    })

    if (deviceDecision.threat) {
      const device = deviceDecision.deviceInfo || {}
      const retryAfterMs = Number(deviceDecision.retryAfterMs || 0)
      safeNotify("notifyThreat", {
        network,
        ip,
        type: "device-adaptive",
        limitKey: `${deviceDecision.notificationKey}:${deviceDecision.action}`,
        detail: [
          `Action: ${deviceDecision.action}`,
          `Browser: ${device.browser || "Unknown"}`,
          `OS: ${device.operatingSystem || "Unknown"}`,
          `Device: ${device.device || "Unknown"}`,
          `Claims in Window: ${deviceDecision.eventCount}`,
          `Dense Threshold: ${deviceDecision.denseCount}`,
          `Unique IP: ${deviceDecision.uniqueIPs}`,
          `Unique Network: ${deviceDecision.uniqueNetworks}`,
          `Score: ${deviceDecision.score}`,
          retryAfterMs ? `Penalty: ${Math.ceil(retryAfterMs / 60000)} minutes` : "Penalty: observe only"
        ].join("\n"),
        requestCount: deviceDecision.eventCount,
        cooldownUntil: retryAfterMs ? now() + retryAfterMs : 0
      })
    }

    if (deviceDecision.blocked) {
      return fail(
        res,
        deviceDecision.code,
        200,
        {
          cooldown: Math.ceil(deviceDecision.retryAfterMs / 60000),
          cooldownMs: deviceDecision.retryAfterMs,
          deviceAdaptive: true
        }
      )
    }

    /* =========================
    SECURITY ANALYSIS
    ========================= */
    const securityAnalysis =
      await analyzeRequest({
        rawIP,
        ip,
        network,
        address
      })

    if (securityAnalysis.blocked) {
      return fail(
        res,
        securityAnalysis.code,
        securityAnalysis.statusCode || 200,
        securityAnalysis.extra || {}
      )
    }

    const {
      intel,
      datacenterProvider,
      datacenterLimitKey,
      isUnknownProvider,
      isUnknownBurst
    } = securityAnalysis
    const datacenterPolicyActive =
      isDatacenterPolicyActive()
    const normalPathIntel =
      intel.isDatacenter && !datacenterPolicyActive
        ? { ...intel, isDatacenter: false }
        : intel

    const today = todayUTC()

    /* =========================
    CAPTCHA VERIFY
    ========================= */
    const captchaCheck = await verifyClaimCaptcha({
      fetchFn,
      secret: process.env.HCAPTCHA_SECRET_KEY,
      sitekey: process.env.HCAPTCHA_SITEKEY,
      token,
      remoteIp: rawIP,
      ip,
      network,
      intel
    })

    if (captchaCheck.blocked) {
      return fail(
        res,
        captchaCheck.code
      )

    }

    const ipData =
      stmtGetIPLog.get(ip, today) || {
        count: 0
      }

    /* =========================
    CLAIM ACCESS
    ========================= */
    const claimAccess =
      checkPostCaptchaAccess({
        intel,
        ip,
        address,
        network,
        ipData,
        ipDailyLimit: IP_DAILY_LIMIT,
        isUnknownProvider,
        claim: stmtGetClaim.get(address, network) || {
          count: 0,
          last: 0,
          day: today
        },
        today,
        cooldown: COOLDOWN,
        maxClaims: MAX_CLAIMS
      })

    if (claimAccess.blocked) {
      return fail(
        res,
        claimAccess.code,
        claimAccess.statusCode || 200,
        claimAccess.extra || {}
      )
    }

    const claim = claimAccess.claim

    try {
      /* =========================
      GET WALLET
      ========================= */
      console.log(
        "[TX STAGE] get-wallet",
        {
          network,
          ip,
          datacenterLimitKey: intel.isDatacenter && datacenterPolicyActive ? datacenterLimitKey : ""
        }
      )

      const wallet = await getWallet(network)
      const provider = wallet.provider
      const activeRpc = getActiveRpc(network)

      /* =========================
      CLAIM AMOUNT
      ========================= */
      const baseClaimAmount =
        ethers.parseEther(
          getClaimAmount(network)
        )

      const {
        rewardType,
        claimAmount,
        claimAmountText
      } = calculateReward({
        intel,
        isUnknownBurst,
        isUnknownProvider,
        baseClaimAmount,
        formatAmount: ethers.formatEther
      })

      if (isDailyFaucetSpendExceeded(today, claimAmountText)) {
        return fail(res, "FAUCET_BUSY")
      }

      /* =========================
      WALLET BALANCE
      ========================= */
      const balance = await provider.getBalance(wallet.address)
      const required =
        claimAmount * 2n

      if (balance < required) {
        return fail(res, "FAUCET_BUSY")
      }

      /* =========================
      SEND TX
      ========================= */
      console.log(
        "[TX STAGE] queue-send",
        {
          network,
          ip,
          amount: claimAmountText,
          rewardType,
          rpc: activeRpc,
          datacenterLimitKey: intel.isDatacenter && datacenterPolicyActive ? datacenterLimitKey : ""
        }
      )

      const tx = await queueTx(network, async () =>
        sendWithRetry(
          network,
          rewardType,
          async (
            currentWallet,
            retry,
            reward
       ) =>
            buildTx(
              currentWallet,
              address,
              claimAmount,
              reward,
              retry
            )
        )
      )

      console.log(
        "[TX STAGE] wait-confirmation",
        {
          network,
          hash: tx.hash,
          rewardType,
          datacenterLimitKey: intel.isDatacenter && datacenterPolicyActive ? datacenterLimitKey : ""
        }
      )

      const receipt =
        await waitTx(tx)

      const gasFee =
        formatEvmGasFee(receipt)

      const responseTime = now() - startedAt

      /* =========================
      FAUCET BALANCE
      ========================= */
      const faucetBalance =
        await provider.getBalance(
          wallet.address
        )

      const faucetBalanceText =
        Number(
          ethers.formatEther(
            faucetBalance
        )
      ).toFixed(6)

      /* =========================
      UPDATE CLAIM
      ========================= */
      const claimTime = now()

      stmtUpsertClaim.run(address, network, claim.count + 1, claimTime, today)

      /* =========================
      UPDATE STATS
      ========================= */
      stmtUpsertStats.run(network, Number(claimAmountText))

      /* =========================
      UPDATE IP LOG
      ========================= */
      if (!intel.isDatacenter || !datacenterPolicyActive) {

        stmtUpsertIPLog.run(
          ip,
          ipData.count + 1,
          today
        )

      }

      /* =========================
      UPDATE DATACENTER PROVIDER LOG
      ========================= */
      if (intel.isDatacenter && datacenterPolicyActive) {

        stmtInsertDatacenterProviderLog.run(
          datacenterLimitKey,
          network,
          tx.hash,
          now()
        )

      }

      /* =========================
      CLAIM LOG
      ========================= */
      const successNumber =
        nextDailySuccessNumber(today)

      const claimLogResult =
        stmtInsertClaimLog.run(
          address,
          ip,
          rawIP,
          network,
          tx.hash,
          Number(claimAmountText),
          activeRpc,
          intel.asn || "",
          intel.provider || intel.org || "",
          intel.country || "",
          intel.countryCode || "",
          intel.city || "",
          responseTime,
          userAgent,
          JSON.stringify(clientHints),
          rewardType,
          "success",
          getActiveCampaignId(),
          today,
          successNumber,
          now()
        )

      homeStats.recordClaim({
        claimedAt: claimTime,
        network,
        networkName: networks[network]?.name || network
      })

      if (!intel.isDatacenter || !datacenterPolicyActive) {
        recordSuccessfulResidentialClaim({
          network,
          intel: normalPathIntel,
          ip,
          address
        })
      }
      recordSuccessfulNetworkClaim(network)


      recordSuccessfulFindIPProxyClaim({ ip, intel })

      /* =========================
      MONITOR SUCCESS TX
      ========================= */
      if (intel.isDatacenter) {
        safeNotify("notifyThreat", {
          type: "datacenter-ip",
          ip,
          network,
          detail: datacenterProvider,
          provider: intel.org || "",
          asn: intel.asn || "",
          country: intel.country || "",
          city: intel.city || "",
          limitKey: datacenterLimitKey,
          forceNotify: true
        })
      }

      safeNotify("notifyTx", {
        network,
        address,
        ip,
        rawIP,
        amount: claimAmountText,
        balance: faucetBalanceText,
        symbol: config.symbol,
        hash: tx.hash,
        gasFee,
        explorer: config.explorer,
        responseTime,
        rpc: activeRpc,
        userAgent,
        clientHints,
        intel,
        datacenterProvider: intel.isDatacenter ? datacenterProvider : "",
        datacenterLimitKey: intel.isDatacenter ? datacenterLimitKey : "",
        rewardType,
        campaignId: getActiveCampaignId(),
        country: intel.country || "",
        city: intel.city || "",
        successNumber
      })

      if (datacenterPolicyActive) {
        recordProviderLimitIfNeeded({
          intel,
          datacenterLimitKey,
          datacenterProvider,
          ip,
          network
        })
      }

      /* =========================
      SUCCESS RESPONSE
      ========================= */
      return ok(res, {
        code: "SUCCESS",
        hash: tx.hash,
        rewardType,
        isMiniReward: rewardType === "suspicious-mini",
        amount: claimAmountText,
        symbol: config.symbol,
        responseTime,
        rpc: activeRpc,
        explorer: config.explorer,
        normalizedIP: ip,
        campaignId: getActiveCampaignId(),
        cooldown: Math.ceil(COOLDOWN / 60000),
        cooldownMs: COOLDOWN,
        nextClaimAt: now() + COOLDOWN
      })
    } finally {
      unlockAddress(address)
    }
  } catch (err) {
    if (captchaTimeout) {
      clearTimeout(captchaTimeout)
    }

    console.error("[REQUEST ERROR]", err)
    safeNotify("notifyError", req.network, err)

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
  asset
}))

/* =========================
NETWORK ROUTE
========================= */
app.use(
  "/api/:network",
  (req, res, next) => {
    const network = String(req.params.network || "").trim().toLowerCase()

    if (!networks[network]) {
      return fail(res, "NETWORK_DISABLED", 404)
    }

    req.network = network
    next()
  },
  router
)

/* =========================
PAGE ROUTES
========================= */
app.use("/", (req, res, next) => {
  if (req.method === "GET") {
    res.setHeader("Cache-Control", "no-cache")
  }

  next()
}, faucetRoutes)

/* =========================
UNHANDLED REJECTION
========================= */
process.on("unhandledRejection", err => {
  console.error("[UNHANDLED REJECTION]", err)
})

/* =========================
UNCAUGHT EXCEPTION
========================= */
process.on("uncaughtException", err => {
  console.error("[UNCAUGHT EXCEPTION]", err)
})

/* =========================
GRACEFUL SHUTDOWN
========================= */
let shuttingDown = false

async function shutdown(signal) {
  if (shuttingDown) {
    return
  }

  shuttingDown = true
  console.log(`[SHUTDOWN] ${signal}`)

  try {
    for (const [, cache] of providerCache) {
      destroyProvider(cache.provider)
    }

    db.pragma("wal_checkpoint(TRUNCATE)")
  } catch (err) {
    console.error("[SHUTDOWN ERROR]", err)
  }

  try {
    db.close()
    console.log("[DB CLOSED]")
  } catch (err) {
    console.error("[DB CLOSE ERROR]", err)
  }

  process.exit(0)
}

process.on("SIGINT", () => shutdown("SIGINT"))
process.on("SIGTERM", () => shutdown("SIGTERM"))

/* =========================
START SERVER
========================= */
const PORT = Number(process.env.PORT || 3020)

app.listen(PORT, () => {
  console.log(`Faucet V2 running on ${PORT}`)
})
