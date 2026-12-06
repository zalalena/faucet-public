"use strict"

const crypto = require("crypto")
const net = require("net")
const path = require("path")
const fs = require("fs")
const { createDeviceSecurity } = require("../home/services/device")

// Security policy belongs to the shared Non-EVM boundary, not to an
// individual chain. This path is independent of each service's working
// directory and intentionally takes precedence over the 15 engine .env files.
function loadSharedSecurityEnv() {
  const file = path.join(__dirname, ".env")
  if (!fs.existsSync(file)) return
  for (const rawLine of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#")) continue
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/)
    if (!match) continue
    let [, key, value] = match
    // Device policy is intentionally owned by home/.env for every engine.
    if (key.startsWith("DEVICE_SECURITY_")) continue
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1)
    }
    process.env[key] = value
  }
}
loadSharedSecurityEnv()

/*
 * Shared non-EVM security boundary.
 *
 * Each faucet keeps its chain-specific transaction code in its own server.js.
 * This module owns the HTTP boundary that every non-EVM faucet has in common:
 * origin checks, security headers, request shaping, API throttling, browser
 * checks, signed verification helpers, and CAPTCHA verification.
 */

const DEFAULTS = Object.freeze({
  apiWindowMs: 60 * 1000,
  apiLimit: 60,
  claimWindowMs: 30 * 1000,
  claimLimit: 3,
  verifyWindowMs: 60 * 1000,
  verifyLimit: 15,
  maxEntries: 50000,
  captchaTimeoutMs: 10000
})

function parseList(value = "") {
  return String(value || "")
    .split(",")
    .map(item => item.trim())
    .filter(Boolean)
}

function normalizeIP(value = "") {
  let ip = String(value || "").trim()
  if (ip.startsWith("::ffff:")) ip = ip.slice(7)
  if (!ip || net.isIP(ip) !== 6) return ip

  const [leftText, rightText] = ip.split("::")
  const left = leftText ? leftText.split(":") : []
  const right = rightText ? rightText.split(":") : []
  const sections = ip.includes("::")
    ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
    : ip.split(":")

  // A /64 prefix is deliberate: it stops IPv6 rotation without retaining the
  // complete client address as the limiter key.
  return sections.slice(0, 4).map(part => (part || "0").toLowerCase().padStart(4, "0")).join(":")
}

function safeEqual(left, right) {
  const a = Buffer.from(String(left || ""))
  const b = Buffer.from(String(right || ""))
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}

// Keep the non-EVM meaning identical to EVM/services/datacenter.js:
// 0 = allow through the normal residential path, 1 = restricted/mini reward,
// 2 = reject every detected data-center request.
function getDatacenterPolicyMode(value = process.env.DATACENTER_POLICY_MODE) {
  const normalized = String(value ?? "1").trim()
  return ["0", "1", "2"].includes(normalized) ? Number(normalized) : 1
}

function isEnvSwitchEnabled(name, defaultValue = true) {
  const value = process.env[name]
  if (value === undefined || value === "") return defaultValue
  return String(value).trim() !== "0"
}

function getDatacenterPolicyConfig() {
  return {
    mode: getDatacenterPolicyMode(),
    countryLimitEnabled: isEnvSwitchEnabled("DATACENTER_COUNTRY_LIMIT_ENABLED", true),
    networkLimitEnabled: isEnvSwitchEnabled("DATACENTER_NETWORK_LIMIT_ENABLED", true)
  }
}

function normalizeDatacenterCountry(intel = {}) {
  const value = String(intel.countryCode || intel.country || "unknown")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
  return value || "unknown"
}

function buildDatacenterLimitKey({ engine, intel, provider, getProviderKey, policy }) {
  const providerKey = String(intel?.datacenterProviderKey || getProviderKey(provider) || "unknown")
  const scope = policy.networkLimitEnabled ? String(engine) : "global"
  if (!policy.countryLimitEnabled) return `DC:${scope}:${providerKey}`
  return `DC:${scope}:${normalizeDatacenterCountry(intel)}:${providerKey}`
}

let sharedDatacenterLedger = null
let sharedDeviceSecurity = null

function getSharedDatacenterLedgerPath() {
  const configured = String(process.env.NONEVM_SECURITY_LEDGER_PATH || "data/security-ledger.db").trim()
  return path.isAbsolute(configured) ? configured : path.join(__dirname, configured)
}

function resolveDatabaseConstructor() {
  try {
    return require("better-sqlite3")
  } catch (_) {
    // Security.js is loaded from nonevm/, while production dependencies can
    // also be installed inside an individual engine directory.
    if (typeof module.parent?.require === "function") {
      return module.parent.require("better-sqlite3")
    }
    throw new Error("better-sqlite3 is required for the shared security ledger")
  }
}

function createSharedDatacenterLedger({ Database = resolveDatabaseConstructor(), databasePath = getSharedDatacenterLedgerPath(), now = () => Date.now() } = {}) {
  fs.mkdirSync(path.dirname(databasePath), { recursive: true })
  const db = new Database(databasePath)
  db.pragma("journal_mode = WAL")
  db.pragma("busy_timeout = 5000")
  db.exec(`
    CREATE TABLE IF NOT EXISTS security_datacenter_quota (
      scope TEXT NOT NULL,
      limit_key TEXT NOT NULL,
      reservation_id TEXT NOT NULL,
      status TEXT NOT NULL,
      transaction_ref TEXT NOT NULL DEFAULT '',
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (scope, limit_key, reservation_id)
    );
    CREATE INDEX IF NOT EXISTS idx_security_datacenter_quota_active
      ON security_datacenter_quota(scope, limit_key, expires_at);
  `)

  const cleanup = db.prepare("DELETE FROM security_datacenter_quota WHERE expires_at <= ?")
  const countActive = db.prepare("SELECT COUNT(*) AS total FROM security_datacenter_quota WHERE scope = ? AND limit_key = ? AND expires_at > ?")
  const reserve = db.prepare(`
    INSERT INTO security_datacenter_quota(scope, limit_key, reservation_id, status, transaction_ref, expires_at, created_at, updated_at)
    SELECT ?, ?, ?, 'reserved', '', ?, ?, ?
    WHERE (
      SELECT COUNT(*) FROM security_datacenter_quota
      WHERE scope = ? AND limit_key = ? AND expires_at > ?
    ) < ?
  `)
  const commit = db.prepare("UPDATE security_datacenter_quota SET status = 'committed', transaction_ref = ?, expires_at = ?, updated_at = ? WHERE scope = ? AND limit_key = ? AND reservation_id = ? AND status = 'reserved'")
  const release = db.prepare("DELETE FROM security_datacenter_quota WHERE scope = ? AND limit_key = ? AND reservation_id = ? AND status = 'reserved'")

  function clean(current = now()) {
    cleanup.run(current)
  }

  return {
    count(limitKey) {
      const current = now()
      clean(current)
      return Number(countActive.get("global", String(limitKey), current)?.total || 0)
    },
    reserve({ limitKey, limit, windowMs, holdMs }) {
      const current = now()
      clean(current)
      const reservationId = crypto.randomUUID()
      const reservationExpiry = current + Math.max(5 * 60 * 1000, Number(holdMs || 0))
      const result = reserve.run(
        "global", String(limitKey), reservationId, reservationExpiry, current, current,
        "global", String(limitKey), current, Math.max(1, Number(limit || 1))
      )
      if (result.changes !== 1) return null
      let committed = false
      return {
        commit(transactionRef) {
          if (committed) return true
          const commitExpiry = now() + Math.max(1000, Number(windowMs || 0))
          const result = commit.run(String(transactionRef || ""), commitExpiry, now(), "global", String(limitKey), reservationId)
          committed = result.changes === 1
          return committed
        },
        release() {
          if (!committed) release.run("global", String(limitKey), reservationId)
        }
      }
    }
  }
}

function getSharedDatacenterLedger() {
  if (!sharedDatacenterLedger) sharedDatacenterLedger = createSharedDatacenterLedger()
  return sharedDatacenterLedger
}

function getSharedDeviceSecurity() {
  if (!sharedDeviceSecurity) {
    sharedDeviceSecurity = createDeviceSecurity({
      Database: resolveDatabaseConstructor(),
      dataDir: path.join(__dirname, "..", "home", "data")
    })
  }
  return sharedDeviceSecurity
}

function createSecurityService({ engine, basePath = "", config = {}, fetchFn = global.fetch, now = () => Date.now() } = {}) {
  if (!engine || !/^[a-z0-9-]{2,40}$/i.test(engine)) {
    throw new Error("A valid non-EVM engine name is required")
  }

  const options = {
    ...DEFAULTS,
    ...config,
    allowedOrigins: config.allowedOrigins || parseList(process.env.ALLOWED_ORIGINS)
  }
  const limits = new Map()
  const threats = new Map()
  const normalizedBasePath = String(basePath || "").replace(/\/+$/, "")

  function trim(map) {
    while (map.size > options.maxEntries) {
      const key = map.keys().next().value
      if (key === undefined) return
      map.delete(key)
    }
  }

  function requestOrigin(req) {
    return String(req.headers.origin || "").replace(/\/+$/, "")
  }

  function allowedOrigins(req) {
    if (options.allowedOrigins.length) return options.allowedOrigins
    const host = String(req.headers.host || "").trim()
    if (!host) return []
    const protocol = String(req.headers["x-forwarded-proto"] || req.protocol || "https").split(",")[0].trim()
    return [`${protocol}://${host}`]
  }

  function isAllowedOrigin(req) {
    const origin = requestOrigin(req)
    if (!origin) return true
    return allowedOrigins(req).includes(origin)
  }

  function isAllowedReferer(req) {
    const referer = String(req.headers.referer || "")
    if (!referer) return true
    return allowedOrigins(req).some(origin => referer === origin || referer.startsWith(`${origin}/`))
  }

  function validateRequest(req) {
    return isAllowedOrigin(req) && isAllowedReferer(req)
  }

  function validateUserAgent(value) {
    const userAgent = String(value || "")
    return userAgent.length >= 10 && !/\b(bot|crawler|spider|curl|wget)\b/i.test(userAgent)
  }

  function addThreat(ip, type, detail = "") {
    const key = `${normalizeIP(ip)}:${String(type || "unknown")}`
    const previous = threats.get(key) || { count: 0, lastAt: 0, detail: "" }
    const next = { count: previous.count + 1, lastAt: now(), detail: String(detail).slice(0, 500) }
    threats.set(key, next)
    trim(threats)
    return next
  }

  function takeLimit(req, bucket, windowMs, limit) {
    const ip = normalizeIP(req.ip || req.socket?.remoteAddress)
    const key = `${bucket}:${ip}`
    const current = now()
    const active = (limits.get(key) || []).filter(timestamp => current - timestamp < windowMs)
    if (active.length >= limit) {
      limits.set(key, active)
      addThreat(ip, "rate-limit", bucket)
      return { limited: true, retryAfterMs: Math.max(0, windowMs - (current - active[0])) }
    }
    active.push(current)
    limits.set(key, active)
    trim(limits)
    return { limited: false, retryAfterMs: 0 }
  }

  function setHeaders(res) {
    res.setHeader("X-Content-Type-Options", "nosniff")
    res.setHeader("X-Frame-Options", "DENY")
    res.setHeader("Referrer-Policy", "same-origin")
    const existingPermissions = String(res.getHeader("Permissions-Policy") || "")
    const securityPermissions = "camera=(), microphone=(), geolocation=(), payment=()"
    res.setHeader("Permissions-Policy", [existingPermissions, securityPermissions].filter(Boolean).join(", "))
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin")
  }

  function middleware(req, res, next) {
    setHeaders(res)
    const origin = requestOrigin(req)
    if (origin && isAllowedOrigin(req)) {
      res.setHeader("Access-Control-Allow-Origin", origin)
      res.setHeader("Vary", "Origin")
      res.setHeader("Access-Control-Allow-Credentials", "true")
    }

    if (req.method === "OPTIONS") {
      if (!isAllowedOrigin(req)) return res.status(403).json({ success: false, error: "ORIGIN_NOT_ALLOWED" })
      res.setHeader("Access-Control-Allow-Methods", "GET,HEAD,POST,OPTIONS")
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Requested-With")
      return res.status(204).end()
    }

    const method = String(req.method || "GET").toUpperCase()
    const path = String(req.path || req.url || "")
    const isApi = path.startsWith("/api/") || path === "/verify-pass" || path === "/gate-challenge"
    if (!isApi) return next()

    if (!["GET", "HEAD", "POST"].includes(method)) {
      return res.status(405).json({ success: false, error: "METHOD_NOT_ALLOWED" })
    }
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && !validateRequest(req)) {
      addThreat(req.ip, "origin-rejected", origin || req.headers.referer || "")
      return res.status(403).json({ success: false, error: "ORIGIN_NOT_ALLOWED" })
    }

    const isClaim = path === "/api/request"
    const isVerify = path === "/verify-pass" || path === "/gate-challenge"
    const rate = isClaim
      ? takeLimit(req, "claim", options.claimWindowMs, options.claimLimit)
      : takeLimit(req, isVerify ? "verify" : "api", isVerify ? options.verifyWindowMs : options.apiWindowMs, isVerify ? options.verifyLimit : options.apiLimit)
    if (rate.limited) {
      res.setHeader("Retry-After", String(Math.max(1, Math.ceil(rate.retryAfterMs / 1000))))
      return res.status(429).json({ success: false, error: "RATE_LIMITED", retryAfterMs: rate.retryAfterMs })
    }
    return next()
  }

  function cookieName() {
    const suffix = normalizedBasePath.replace(/^\//, "").replace(/[^a-z0-9_]/gi, "_")
    return suffix ? `verified_${suffix}` : "verified"
  }

  function signVerification(timestamp, ip) {
    const secret = String(process.env.VERIFY_SECRET || "")
    if (!secret) throw new Error("VERIFY_SECRET is required")
    return crypto.createHmac("sha256", secret).update(`${timestamp}|${normalizeIP(ip)}`).digest("hex")
  }

  function isVerified(req) {
    const match = String(req.headers.cookie || "").match(new RegExp(`(?:^|;\\s*)${cookieName()}=([^;]+)`))
    if (!match) return false
    const [timestamp, signature] = decodeURIComponent(match[1]).split(".")
    const createdAt = Number(timestamp)
    const maxAge = Number(process.env.VERIFY_COOKIE_MAX_AGE_MS || 6 * 60 * 60 * 1000)
    if (!Number.isFinite(createdAt) || createdAt > now() + 60 * 1000 || now() - createdAt > maxAge) return false
    return safeEqual(signature, signVerification(timestamp, req.ip))
  }

  async function verifyCaptcha({ provider = "hcaptcha", token, ip }) {
    if (!token || typeof fetchFn !== "function") return false
    const isTurnstile = provider === "turnstile"
    const secret = isTurnstile ? process.env.TURNSTILE_SECRET : process.env.HCAPTCHA_SECRET_KEY
    if (!secret) return false
    const body = new URLSearchParams({ secret, response: String(token), remoteip: String(ip || "") })
    if (!isTurnstile) body.set("sitekey", String(process.env.HCAPTCHA_SITEKEY || ""))
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), options.captchaTimeoutMs)
    try {
      const response = await fetchFn(isTurnstile ? "https://challenges.cloudflare.com/turnstile/v0/siteverify" : "https://api.hcaptcha.com/siteverify", { method: "POST", body, signal: controller.signal })
      return response.ok && !!(await response.json()).success
    } catch (_) {
      return false
    } finally {
      clearTimeout(timer)
    }
  }

  return {
    engine,
    middleware,
    normalizeIP,
    validateRequest,
    validateUserAgent,
    isVerified,
    signVerification,
    verifyCaptcha,
    addThreat,
    takeLimit,
    getSnapshot: () => ({ engine, limits: limits.size, threats: threats.size })
  }
}

/*
 * Shared engine-security implementation. The adapter receives only the
 * per-engine configuration, SQLite statements, and state maps; transaction
 * code deliberately remains in the engine server.
 */
function createEngineSecurity({
  config,
  statements,
  state,
  fetchFn,
  now = () => Date.now(),
  todayUTC = () => new Date().toISOString().slice(0, 10),
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  getMonitor = () => ({})
} = {}) {
  if (!config || !statements || !state || typeof fetchFn !== "function") {
    throw new Error("createEngineSecurity requires config, statements, state, and fetchFn")
  }

  const {
    ADDRESS_LOCK_TTL,
    ADDRESS_WINDOW,
    ATTACK_CLUSTER_IP_LIMIT,
    ATTACK_CLUSTER_WALLET_LIMIT,
    DATACENTER_ALERT_TTL,
    DATACENTER_PROVIDER_LIMIT,
    DATACENTER_PROVIDER_WINDOW,
    DATACENTER_REGEX,
    IPINFO_TOKEN,
    IP_INTEL_CACHE_TTL,
    IP_INTEL_FAILURE_LIMIT,
    IP_INTEL_PROVIDER_COOLDOWN,
    IP_INTEL_PROVIDER_TIMEOUT,
    IP_INTEL_SQLITE_TTL,
    IP_WINDOW,
    MAX_BURST,
    MULTI_WALLET_ABUSE_LIMIT,
    MULTI_WALLET_WARNING_LIMIT,
    MULTI_WALLET_WARNING_DELAY_MS,
    SHIELD_MODE_MS
  } = config

  const {
    stmtCountASNLog,
    stmtCountDatacenterProviderLog,
    stmtGetIPCache,
    stmtInsertASNLog,
    stmtInsertThreat,
    stmtUpsertIPCache
  } = statements

  const {
    attackClusters,
    datacenterAlertCooldown,
    ipAddressMap,
    ipIntelCache,
    ipIntelProviderHealth,
    ipRequests,
    shieldState,
    threatScores,
    walletLocks
  } = state


  function safeNotify(method, ...args) {
    try {
      const monitor = getMonitor()
      if (typeof monitor?.[method] === "function") {
        monitor[method](...args)
      }
    } catch (error) {
      console.error("[SECURITY MONITOR ERROR]", error)
    }
  }
/* =========================
IP NORMALIZER
========================= */
function normalizeIP(ip = "") {
  ip = String(ip || "").trim()

  if (!ip) return ""

  if (ip.startsWith("::ffff:")) {
    ip = ip.replace("::ffff:", "")
  }

  const ipType = net.isIP(ip)

  if (ipType === 0 || ipType === 4) {
    return ip
  }

  let sections = []

  if (ip.includes("::")) {
    const [leftText, rightText] = ip.split("::")
    const left = leftText ? leftText.split(":") : []
    const right = rightText ? rightText.split(":") : []
    const missing = 8 - (left.length + right.length)
    sections = [...left, ...Array(missing).fill("0"), ...right]
  } else {
    sections = ip.split(":")
  }

  return sections
    .map(value => (value || "0").toLowerCase().padStart(4, "0"))
    .slice(0, 4)
    .join(":")
}

function normalizeProviderKey(value = "") {
  return String(value || "unknown")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "unknown"
}

function getDatacenterProviderKey(value = "") {
  const key = normalizeProviderKey(value)
  const aliases = {
    "amazon-web-services": "aws",
    amazon: "aws",
    aws: "aws",
    "google-cloud": "google",
    gcp: "google",
    google: "google",
    microsoft: "azure",
    azure: "azure",
    "oracle-cloud": "oracle",
    oracle: "oracle",
    oci: "oracle",
    ovhcloud: "ovh",
    ovh: "ovh",
    "1-1": "ionos",
    ionos: "ionos",
    "pq-hosting": "pq-host",
    "pq-host": "pq-host",
    "contabo": "contabo",
    "hetzner": "hetzner",
    "digitalocean": "digitalocean",
    "vultr": "vultr",
    "linode": "linode",
    "akamai": "akamai"
  }

  return aliases[key] || key
}

/* =========================
THREAT SCORE
========================= */
function addThreatScore(ip, score = 1) {
  const next = (threatScores.get(ip) || 0) + score
  threatScores.set(ip, next)
  return next
}

function getThreatScore(ip) {
  return threatScores.get(ip) || 0
}

function logThreat(ip, type, detail = "") {
  try {
    stmtInsertThreat.run(ip, type, String(detail || "").slice(0, 500), now())
  } catch (err) {
    console.error("[THREAT LOG ERROR]", err)
  }
}

/* =========================
MULTI WALLET TRACKER
========================= */
function trackIPAddresses(ip, address) {
  const current = now()
  let records = ipAddressMap.get(ip) || []

  records = records.filter(item => current - item.time < ADDRESS_WINDOW)

  if (!records.find(item => item.address === address)) {
    records.push({
      address,
      time: current
    })
  }

  ipAddressMap.set(ip, records)

  return records.length
}

/* =========================
ATTACK CLUSTER TRACKER
========================= */
function trackAttackCluster(
  provider,
  city,
  ip,
  address
) {
  const current = now()

  const key =
    `${provider}|${city}`

  const records =
    attackClusters.get(key) || []

  const active =
    records.filter(
      item =>
        current - item.time < 5000
    )

  active.push({
    ip,
    address,
    time: current
  })

  attackClusters.set(
    key,
    active
  )

  const ips =
    new Set(
      active.map(
        item => item.ip
      )
    )

  const wallets =
    new Set(
      active.map(
        item => item.address
      )
    )

  return {
    ips: ips.size,
    wallets: wallets.size,
    requests: active.length
  }
}

function getIPLevel(count) {
  if (count <= 5) return "normal"
  if (count <= 10) return "warning"
  return "abuse"
}

/* =========================
ASN TRACKER
========================= */
function trackASN(asn, address) {
  if (!asn) return 0

  const today = todayUTC()

  stmtInsertASNLog.run(
    asn,
    address,
    today,
    now()
  )

  const row = stmtCountASNLog.get(
    asn,
    today
  )

  return Number(row?.total || 0)
}

/* =========================
IP INTEL
========================= */
function normalizeLookupIP(ip = "") {
  const value = String(ip || "").trim()

  if (value.startsWith("::ffff:")) {
    return value.replace("::ffff:", "")
  }

  return value
}

function normalizeASN(value = "") {
  const text = String(value || "").trim()

  if (!text) {
    return ""
  }

  const match = text.match(/AS\d+/i) || text.match(/\b\d+\b/)

  if (!match) {
    return text
  }

  const asn = String(match[0]).toUpperCase()

  return asn.startsWith("AS") ? asn : `AS${asn}`
}

const countryDisplayNames =
  typeof Intl !== "undefined" && Intl.DisplayNames
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null

function normalizeCountryCode(value = "") {
  const code = String(value || "").trim().toUpperCase()

  return /^[A-Z]{2}$/.test(code) ? code : ""
}

function countryNameFromCode(code = "") {
  const countryCode = normalizeCountryCode(code)

  if (!countryCode || !countryDisplayNames) {
    return ""
  }

  try {
    const name = countryDisplayNames.of(countryCode)

    return name && name !== countryCode ? name : ""
  } catch (_) {
    return ""
  }
}

function normalizeCountry(raw = {}) {
  const explicitCode =
    normalizeCountryCode(raw.countryCode || raw.country_code)

  const rawCountry =
    String(raw.country || raw.countryName || raw.country_name || "")
      .trim()

  const countryCode =
    explicitCode ||
    normalizeCountryCode(rawCountry)

  const country =
    countryNameFromCode(countryCode) ||
    (
      normalizeCountryCode(rawCountry)
        ? ""
        : rawCountry
    )

  return {
    country,
    countryCode
  }
}

function normalizeText(value = "") {
  return String(value || "")
    .trim()
    .replace(/\s+/g, " ")
}

function escapeRegExp(value = "") {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function buildIPIntel(raw = {}, source = "unknown") {
  const asn = normalizeASN(raw.asn)
  const rawOrg = normalizeText(raw.org || raw.provider || raw.isp)
  const org =
    asn
      ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim()
      : rawOrg
  const {
    country,
    countryCode
  } = normalizeCountry(raw)
  const city = normalizeText(raw.city)
  const region = normalizeText(raw.region || raw.regionName)
  const provider = normalizeText(raw.provider || org)
  const lookupText = `${org} ${asn}`
  const datacenterMatch = lookupText.match(DATACENTER_REGEX)
  const datacenterProvider = datacenterMatch?.[0] || ""

  return {
    org,
    asn,
    country,
    countryCode,
    city,
    region,
    provider,
    datacenter: !!datacenterMatch,
    vpn: !!raw.vpn,
    proxy: !!raw.proxy,
    isDatacenter: !!datacenterMatch,
    datacenterProvider,
    datacenterProviderKey: getDatacenterProviderKey(datacenterProvider),
    source,
    lookupFailed: false
  }
}

function isValidIPIntel(intel) {
  return !!(
    intel &&
    (
      intel.org ||
      intel.asn
    )
  )
}

function getIPIntelProviderState(provider) {
  const state =
    ipIntelProviderHealth.get(provider) || {
      failures: 0,
      disabledUntil: 0
    }

  if (state.disabledUntil && now() >= state.disabledUntil) {
    state.failures = 0
    state.disabledUntil = 0
    ipIntelProviderHealth.set(provider, state)
  }

  return state
}

function isIPIntelProviderAvailable(provider) {
  return !getIPIntelProviderState(provider).disabledUntil
}

function markIPIntelProviderSuccess(provider) {
  ipIntelProviderHealth.set(provider, {
    failures: 0,
    disabledUntil: 0
  })
}

function markIPIntelProviderFailure(provider, err) {
  const state = getIPIntelProviderState(provider)
  const failures = state.failures + 1
  const disabledUntil =
    failures >= IP_INTEL_FAILURE_LIMIT
      ? now() + IP_INTEL_PROVIDER_COOLDOWN
      : 0

  ipIntelProviderHealth.set(provider, {
    failures,
    disabledUntil
  })

  console.error(
    "[IP INTEL PROVIDER ERROR]",
    provider,
    err?.message || err
  )
}

async function fetchJsonWithTimeout(url, provider) {
  const controller = new AbortController()
  const timer = setTimeout(
    () => controller.abort(),
    IP_INTEL_PROVIDER_TIMEOUT
  )

  try {
    const response = await fetchFn(url, {
      signal: controller.signal,
      headers: {
        "user-agent": "faucet-server/2.0"
      }
    })

    if (!response.ok) {
      throw new Error(`${provider} HTTP ${response.status}`)
    }

    return response.json()
  } finally {
    clearTimeout(timer)
  }
}

const IP_INTEL_PROVIDERS = [
  {
    name: "ipinfo",
    async lookup(ip) {
      const suffix =
        IPINFO_TOKEN
          ? `?token=${encodeURIComponent(IPINFO_TOKEN)}`
          : ""
      const data =
        await fetchJsonWithTimeout(
          `https://ipinfo.io/${encodeURIComponent(ip)}/json${suffix}`,
          "ipinfo"
        )

      if (data.error) {
        throw new Error(data.error?.message || "ipinfo invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn || data.org,
        countryCode: data.country,
        city: data.city,
        region: data.region
      }, "ipinfo")
    }
  },
  {
    name: "ipapi",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
          "ipapi"
        )

      if (data.error) {
        throw new Error(data.reason || "ipapi invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn,
        country: data.country_name,
        countryCode: data.country_code || data.country,
        city: data.city,
        region: data.region
      }, "ipapi")
    }
  },
  {
    name: "ipwhois",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipwho.is/${encodeURIComponent(ip)}`,
          "ipwhois"
        )

      if (data.success === false) {
        throw new Error(data.message || "ipwhois invalid response")
      }

      return buildIPIntel({
        org: data.connection?.org || data.connection?.isp,
        asn: data.connection?.asn,
        country: data.country,
        countryCode: data.country_code,
        city: data.city,
        region: data.region
      }, "ipwhois")
    }
  },
  {
    name: "ipregistry",
    isConfigured() {
      return !!(
        process.env.IPREGISTRY_KEY ||
        process.env.IPREGISTRY_API_KEY
      )
    },
    async lookup(ip) {
      const key = process.env.IPREGISTRY_KEY || process.env.IPREGISTRY_API_KEY
      const data =
        await fetchJsonWithTimeout(
          `https://api.ipregistry.co/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}`,
          "ipregistry"
        )

      if (data.code || data.message) {
        throw new Error(data.message || "ipregistry invalid response")
      }

      return buildIPIntel({
        org:
          data.connection?.organization ||
          data.company?.name ||
          data.carrier?.name,
        asn: data.connection?.asn,
        country:
          data.location?.country?.name ||
          data.location?.country?.code,
        countryCode: data.location?.country?.code,
        city: data.location?.city,
        region:
          data.location?.region?.name ||
          data.location?.region?.code
      }, "ipregistry")
    }
  }
]

function getIPIntelProviderOrder() {
  return IP_INTEL_PROVIDERS
}

function intelFromSQLiteRow(row) {
  return buildIPIntel({
    org: row.org,
    asn: row.asn,
    country: row.country,
    countryCode: row.country_code,
    city: row.city,
    region: row.region,
    provider: row.provider
  }, row.source || "sqlite")
}

function logIPIntelLookup(info) {
  console.log("[IP INTEL]", {
    provider: info.provider || "",
    source: info.source || "",
    memoryCache: !!info.memoryCache,
    sqliteCache: !!info.sqliteCache,
    fallback: info.fallback || "",
    lookupTime: `${info.lookupTime || 0}ms`
  })
}

function getDatacenterLimitInfo(network, intel) {
  const datacenterProvider =
    intel.datacenterProvider ||
    intel.org ||
    intel.asn ||
    "unknown"

  const datacenterLimitKey =
    `DC:${network}:${intel.datacenterProviderKey || getDatacenterProviderKey(datacenterProvider)}`

  return {
    datacenterProvider,
    datacenterLimitKey
  }
}

function getDatacenterProviderCount(datacenterLimitKey, network) {
  const row =
    stmtCountDatacenterProviderLog.get(
      datacenterLimitKey,
      network,
      now() - DATACENTER_PROVIDER_WINDOW
    ) || {
      total: 0
    }

  return Number(row.total || 0)
}

function isDatacenterProviderLimited(datacenterLimitKey, network) {
  return (
    getDatacenterProviderCount(datacenterLimitKey, network) >=
    DATACENTER_PROVIDER_LIMIT
  )
}

/* =========================
DATACENTER FAST PATH
========================= */
function handleDatacenterRequest({
  ip,
  network,
  intel,
  datacenterProvider,
  datacenterLimitKey
}) {
  const providerCount =
    getDatacenterProviderCount(
      datacenterLimitKey,
      network
    )

  logThreat(
    ip,
    network,
    "datacenter-ip",
    datacenterProvider
  )

  if (providerCount < DATACENTER_PROVIDER_LIMIT) {
    return {
      blocked: false,
      providerCount
    }
  }

  logThreat(
    ip,
    network,
    "provider-limit",
    datacenterLimitKey
  )

  safeNotify(
    "notifyProviderLimit",
    {
      provider: datacenterProvider,
      providerOrg: intel.org || "",
      asn: intel.asn || "",
      limitKey: datacenterLimitKey,
      ip,
      network,
      country: intel.country,
      city: intel.city,
      requestCount: providerCount,
      limit: DATACENTER_PROVIDER_LIMIT
    }
  )

  return {
    blocked: true,
    code: "PROVIDER_LIMIT",
    providerCount
  }
}

/* =========================
RESIDENTIAL FLOW
========================= */
async function processResidentialRequest({
  rawIP,
  ip,
  network,
  intel,
  address
}) {
  const cluster =
    trackAttackCluster(
      intel.org || "unknown",
      intel.city || "unknown",
      ip,
      address
    )

  if (
    cluster.wallets >= ATTACK_CLUSTER_WALLET_LIMIT &&
    cluster.ips >= ATTACK_CLUSTER_IP_LIMIT
  ) {
    shieldState.until =
      now() + SHIELD_MODE_MS

    logThreat(
      ip,
      network,
      "attack-cluster",
      JSON.stringify(cluster)
    )

    safeNotify(
      "notifyThreat",
      {
        type: "attack-cluster",
        ip,
        network,
        detail: cluster
      }
    )

    return {
      blocked: true,
      code: "FAUCET_BUSY"
    }
  }

  const threatScore = getThreatScore(ip)
  const logs = (ipRequests.get(ip) || []).filter(
    item => now() - item < IP_WINDOW
  )

  const isUnknownProvider =
    intel.lookupFailed ||
    !intel.org ||
    !intel.asn

  const isUnknownBurst =
    isUnknownProvider &&
    logs.length + 1 >= 2

  if (isUnknownProvider) {
    logThreat(
      ip,
      network,
      "unknown-provider",
      rawIP
    )
  }

  if (logs.length >= MAX_BURST) {
    logThreat(ip, network, "burst-spam", `burst=${logs.length}`)
    safeNotify("notifyAbuse", ip, "burst", logs.length)
    addThreatScore(ip, 2)

    return {
      blocked: true,
      code: "TOO_MANY_REQUESTS",
      statusCode: 429
    }
  }

  logs.push(now())
  ipRequests.set(ip, logs)

  const addressCount = trackIPAddresses(ip, address)
  const level = getIPLevel(addressCount)

  if (level === "warning") {
    await sleep(600)
  }

  if (threatScore >= 5) {
    await sleep(1500)
  }

  if (level === "abuse" || threatScore >= 8) {
    logThreat(ip, network, "multi-wallet", `wallets=${addressCount}`)
    safeNotify("notifyAbuse", ip, "multi-wallet", addressCount)

    return {
      blocked: true,
      code: "MULTI_WALLET"
    }
  }

  return {
    blocked: false,
    isUnknownProvider,
    isUnknownBurst
  }
}


/* =========================
IP NORMALIZER
========================= */
function normalizeIP(ip = "") {
  ip = String(ip || "").trim()

  if (!ip) {
    return ""
  }

  /* =========================
  IPV4-MAPPED IPV6
  ========================= */
  if (ip.startsWith("::ffff:")) {
    ip = ip.replace("::ffff:", "")
  }

  const ipType = net.isIP(ip)

  /* =========================
  INVALID OR IPV4
  ========================= */
  if (ipType === 0 || ipType === 4) {
    return ip
  }

  /* =========================
  IPV6 NORMALIZATION
  ========================= */
  let sections = []

  if (ip.includes("::")) {
    const [leftText, rightText] = ip.split("::")
    const left = leftText ? leftText.split(":") : []
    const right = rightText ? rightText.split(":") : []
    const missing = 8 - (left.length + right.length)

    sections = [...left, ...Array(missing).fill("0"), ...right]
  } else {
    sections = ip.split(":")
  }

  return sections
    .map(value => (value || "0").toLowerCase().padStart(4, "0"))
    .slice(0, 4)
    .join(":")
}

/* =========================
THREAT SCORE
========================= */
function addThreatScore(ip, score = 1) {
  const next = (threatScores.get(ip) || 0) + score
  threatScores.set(ip, next)
  return next
}

function getThreatScore(ip) {
  return threatScores.get(ip) || 0
}

/* =========================
MULTI WALLET TRACKER
========================= */
function trackIPAddresses(ip, address) {
  const current = now()
  const existing = ipAddressMap.get(ip) || []
  const records = existing.filter(item => current - item.time < ADDRESS_WINDOW)

  if (!records.some(item => item.address === address)) {
    records.push({
      address,
      time: current
    })
  }

  ipAddressMap.set(ip, records)
  return records.length
}

/* =========================
IP LEVEL
========================= */
function getIPLevel(count) {
  if (count <= MULTI_WALLET_WARNING_LIMIT) {
    return "normal"
  }

  if (count <= MULTI_WALLET_ABUSE_LIMIT) {
    return "warning"
  }

  return "abuse"
}

/* =========================
ASN TRACKER
========================= */
function trackASN(asn, address) {
  if (!asn) {
    return 0
  }

  const day = todayUTC()

  stmtInsertASNLog.run(
    asn,
    address,
    day,
    now()
  )

  const row =
    stmtCountASNLog.get(
      asn,
      day
    )

  return Number(
    row?.total || 0
  )
}

/* =========================
ATTACK CLUSTER TRACKER
========================= */
function trackAttackCluster(
  provider,
  city,
  ip,
  address
) {
  const current = now()

  const key =
    `${provider}|${city}`

  const records =
    attackClusters.get(key) || []

  const active =
    records.filter(
      item =>
        current - item.time < 5000
    )

  active.push({
    ip,
    address,
    time: current
  })

  attackClusters.set(
    key,
    active
  )

  const ips =
    new Set(
      active.map(
        item => item.ip
      )
    )

  const wallets =
    new Set(
      active.map(
        item => item.address
      )
    )

  return {
    ips: ips.size,
    wallets: wallets.size,
    requests: active.length
  }
}

/* =========================
IP INTEL
========================= */
async function getIPIntel(ip) {
  const startedAt = now()
  const lookupIP = normalizeLookupIP(ip)
  const cacheKey = normalizeIP(lookupIP) || lookupIP
  const failedProviders = []

  try {
    const cached = ipIntelCache.get(cacheKey)

    if (cached && now() - cached.time < IP_INTEL_CACHE_TTL) {
      logIPIntelLookup({
        provider: cached.data.source,
        source: cached.data.source,
        memoryCache: true,
        sqliteCache: false,
        lookupTime: now() - startedAt
      })

      return cached.data
    }

    const sqliteCached = stmtGetIPCache.get(cacheKey)

    if (
      sqliteCached &&
      now() - Number(sqliteCached.updated_at || 0) < IP_INTEL_SQLITE_TTL
    ) {
      const intel = intelFromSQLiteRow(sqliteCached)

      ipIntelCache.set(cacheKey, {
        data: intel,
        time: now()
      })

      logIPIntelLookup({
        provider: intel.source,
        source: intel.source,
        memoryCache: false,
        sqliteCache: true,
        lookupTime: now() - startedAt
      })

      return intel
    }

    for (const provider of getIPIntelProviderOrder()) {
      if (
        typeof provider.isConfigured === "function" &&
        !provider.isConfigured()
      ) {
        failedProviders.push(`${provider.name}:not-configured`)
        continue
      }

      if (!isIPIntelProviderAvailable(provider.name)) {
        failedProviders.push(`${provider.name}:cooldown`)
        continue
      }

      try {
        const intel = await provider.lookup(lookupIP)

        if (!isValidIPIntel(intel)) {
          throw new Error(`${provider.name} invalid response`)
        }

        markIPIntelProviderSuccess(provider.name)

        ipIntelCache.set(cacheKey, {
          data: intel,
          time: now()
        })

        stmtUpsertIPCache.run(
          cacheKey,
          intel.org || "",
          intel.asn || "",
          intel.country || "",
          intel.countryCode || "",
          intel.city || "",
          intel.region || "",
          intel.provider || intel.org || "",
          intel.source || provider.name,
          now()
        )

        logIPIntelLookup({
          provider: provider.name,
          source: intel.source,
          memoryCache: false,
          sqliteCache: false,
          fallback: failedProviders.join(","),
          lookupTime: now() - startedAt
        })

        return intel
      } catch (err) {
        failedProviders.push(provider.name)
        markIPIntelProviderFailure(provider.name, err)
      }
    }

    throw new Error(
      `All IP intel providers failed: ${failedProviders.join(",")}`
    )
  } catch (err) {
    console.error("[IP INTEL ERROR]", err.message)

    const failedIntel = {
      org: "",
      asn: "",
      country: "",
      countryCode: "",
      city: "",
      region: "",
      provider: "",
      datacenter: false,
      vpn: false,
      proxy: false,
      isDatacenter: false,
      datacenterProvider: "",
      datacenterProviderKey: "",
      source: "",
      lookupFailed: true
    }

    logIPIntelLookup({
      provider: "",
      source: "",
      memoryCache: false,
      sqliteCache: false,
      fallback: failedProviders.join(","),
      lookupTime: now() - startedAt
    })

    return failedIntel
  }
}

function canNotifyDatacenter(ip) {
  const last = datacenterAlertCooldown.get(ip)

  if (last && now() - last < DATACENTER_ALERT_TTL) {
    return false
  }

  datacenterAlertCooldown.set(ip, now())
  return true
}

/* =========================
WALLET LOCK
========================= */
function lockWallet(address) {
  const current = walletLocks.get(address)

  if (current && now() - current < ADDRESS_LOCK_TTL) {
    return false
  }

  walletLocks.set(address, now())
  return true
}

function unlockWallet(address) {
  walletLocks.delete(address)
}


async function verifyTurnstile(token, ip) {
    const params = new URLSearchParams()
    params.append("secret", String(process.env.TURNSTILE_SECRET || ""))
    params.append("response", String(token || ""))
    params.append("remoteip", String(ip || ""))

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 10000)
    try {
      const response = await fetchFn(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        { method: "POST", body: params, signal: controller.signal }
      )
      return response.ok && !!(await response.json()).success
    } finally {
      clearTimeout(timer)
    }
  }

  async function verifyHCaptcha(token, ip) {
    const params = new URLSearchParams()
    params.append("secret", String(process.env.HCAPTCHA_SECRET_KEY || ""))
    params.append("sitekey", String(process.env.HCAPTCHA_SITEKEY || ""))
    params.append("response", String(token || ""))
    params.append("remoteip", String(ip || ""))

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 10000)
    try {
      const response = await fetchFn(
        "https://api.hcaptcha.com/siteverify",
        { method: "POST", body: params, signal: controller.signal }
      )
      return response.ok && !!(await response.json()).success
    } finally {
      clearTimeout(timer)
    }
  }

  return {
    normalizeIP,
    normalizeProviderKey,
    getDatacenterProviderKey,
    addThreatScore,
    getThreatScore,
    logThreat,
    trackIPAddresses,
    trackAttackCluster,
    getIPLevel,
    trackASN,
    getIPIntel,
    getDatacenterLimitInfo,
    getDatacenterProviderCount,
    isDatacenterProviderLimited,
    handleDatacenterRequest,
    processResidentialRequest,
    canNotifyDatacenter,
    lockWallet,
    unlockWallet,
    verifyTurnstile,
    verifyHCaptcha,
    getShieldModeUntil: () => shieldState.until
  }
}


function createTronSecurity({
  config,
  statements,
  state,
  fetchFn,
  now = () => Date.now(),
  todayUTC = () => new Date().toISOString().slice(0, 10),
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  getMonitor = () => ({})
} = {}) {
  const {
    ADDRESS_LOCK_TTL, ADDRESS_WINDOW, ATTACK_CLUSTER_IP_LIMIT,
    ATTACK_CLUSTER_WALLET_LIMIT, DATACENTER_ALERT_TTL,
    DATACENTER_PROVIDER_LIMIT, DATACENTER_PROVIDER_WINDOW, DATACENTER_REGEX,
    IPINFO_TOKEN, IP_INTEL_CACHE_TTL, IP_INTEL_FAILURE_LIMIT,
    IP_INTEL_PROVIDER_COOLDOWN, IP_INTEL_PROVIDER_TIMEOUT, IP_INTEL_SQLITE_TTL,
    IP_WINDOW, MAX_BURST, MULTI_WALLET_ABUSE_LIMIT,
    MULTI_WALLET_WARNING_LIMIT, MULTI_WALLET_WARNING_DELAY_MS, SHIELD_MODE_MS
  } = config
  const {
    stmtCountASNLog, stmtCountDatacenterProviderLog, stmtGetIPCache,
    stmtInsertASNLog, stmtInsertThreat, stmtUpsertIPCache
  } = statements
  const {
    attackClusters, datacenterAlertCooldown, ipAddressMap, ipIntelCache,
    ipIntelProviderHealth, ipRequests, shieldState, threatScores, walletLocks
  } = state
  function safeNotify(method, ...args) {
    const monitor = getMonitor()
    if (typeof monitor?.[method] === "function") monitor[method](...args)
  }

/* =========================
IP NORMALIZER
========================= */
function normalizeIP(ip = "") {
  ip = String(ip || "").trim()

  if (!ip) {
    return ""
  }

  if (ip.startsWith("::ffff:")) {
    ip = ip.replace("::ffff:", "")
  }

  const ipType = net.isIP(ip)

  if (ipType === 0 || ipType === 4) {
    return ip
  }

  let sections = []

  if (ip.includes("::")) {
    const [leftText, rightText] = ip.split("::")
    const left = leftText ? leftText.split(":") : []
    const right = rightText ? rightText.split(":") : []
    const missing = 8 - (left.length + right.length)
    sections = [...left, ...Array(missing).fill("0"), ...right]
  } else {
    sections = ip.split(":")
  }

  return sections
    .map(value => (value || "0").toLowerCase().padStart(4, "0"))
    .slice(0, 4)
    .join(":")
}

function normalizeProviderKey(value = "") {
  return String(value || "unknown")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "unknown"
}

function getDatacenterProviderKey(value = "") {
  const key = normalizeProviderKey(value)
  const aliases = {
    "amazon-web-services": "aws",
    amazon: "aws",
    aws: "aws",
    "google-cloud": "google",
    gcp: "google",
    google: "google",
    microsoft: "azure",
    azure: "azure",
    "oracle-cloud": "oracle",
    oracle: "oracle",
    oci: "oracle",
    ovhcloud: "ovh",
    ovh: "ovh",
    "1-1": "ionos",
    ionos: "ionos",
    "pq-hosting": "pq-host",
    "pq-host": "pq-host",
    pegtech: "peg-tech",
    "peg-tech": "peg-tech",
    "alpha-vps": "alphavps",
    alphavps: "alphavps",
    it7: "it7"
  }

  return aliases[key] || key
}

/* =========================
THREAT SCORE
========================= */
function addThreatScore(ip, score = 1) {
  const next = (threatScores.get(ip) || 0) + score
  threatScores.set(ip, next)
  return next
}

function getThreatScore(ip) {
  return threatScores.get(ip) || 0
}

function logThreat(ip, type, detail = "") {
  try {
    stmtInsertThreat.run(ip, type, String(detail || "").slice(0, 500), now())
  } catch (err) {
    console.error("[THREAT LOG ERROR]", err)
  }
}

/* =========================
MULTI WALLET TRACKER
========================= */
function trackIPAddresses(ip, address) {
  const current = now()
  const existing = ipAddressMap.get(ip) || []
  const records = existing.filter(item => current - item.time < ADDRESS_WINDOW)

  if (!records.some(item => item.address === address)) {
    records.push({
      address,
      time: current
    })
  }

  ipAddressMap.set(ip, records)
  return records.length
}

/* =========================
ATTACK CLUSTER TRACKER
========================= */
function trackAttackCluster(
  provider,
  city,
  ip,
  address
) {
  const current = now()

  const key =
    `${provider}|${city}`

  const records =
    attackClusters.get(key) || []

  const active =
    records.filter(
      item =>
        current - item.time < 5000
    )

  active.push({
    ip,
    address,
    time: current
  })

  attackClusters.set(
    key,
    active
  )

  const ips =
    new Set(
      active.map(
        item => item.ip
      )
    )

  const wallets =
    new Set(
      active.map(
        item => item.address
      )
    )

  return {
    ips: ips.size,
    wallets: wallets.size,
    requests: active.length
  }
}

function getIPLevel(count) {
  if (count <= MULTI_WALLET_WARNING_LIMIT) {
    return "normal"
  }

  if (count <= MULTI_WALLET_ABUSE_LIMIT) {
    return "warning"
  }

  return "abuse"
}

/* =========================
ASN TRACKER
========================= */
function trackASN(network, asn, address) {
  if (!asn) {
    return 0
  }

  const day = todayUTC()

  stmtInsertASNLog.run(
    network.slug,
    asn,
    address,
    day,
    now()
  )

  const row = stmtCountASNLog.get(network.slug, asn, day)
  return Number(row?.total || 0)
}

/* =========================
IP INTEL
========================= */
function normalizeLookupIP(ip = "") {
  const value = String(ip || "").trim()

  if (value.startsWith("::ffff:")) {
    return value.replace("::ffff:", "")
  }

  return value
}

function normalizeASN(value = "") {
  const text = String(value || "").trim()

  if (!text) {
    return ""
  }

  const match = text.match(/AS\d+/i) || text.match(/\b\d+\b/)

  if (!match) {
    return text
  }

  const asn = String(match[0]).toUpperCase()

  return asn.startsWith("AS") ? asn : `AS${asn}`
}

const countryDisplayNames =
  typeof Intl !== "undefined" && Intl.DisplayNames
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null

function normalizeCountryCode(value = "") {
  const code = String(value || "").trim().toUpperCase()

  return /^[A-Z]{2}$/.test(code) ? code : ""
}

function countryNameFromCode(code = "") {
  const countryCode = normalizeCountryCode(code)

  if (!countryCode || !countryDisplayNames) {
    return ""
  }

  try {
    const name = countryDisplayNames.of(countryCode)

    return name && name !== countryCode ? name : ""
  } catch (_) {
    return ""
  }
}

function normalizeCountry(raw = {}) {
  const explicitCode =
    normalizeCountryCode(raw.countryCode || raw.country_code)

  const rawCountry =
    String(raw.country || raw.countryName || raw.country_name || "")
      .trim()

  const countryCode =
    explicitCode ||
    normalizeCountryCode(rawCountry)

  const country =
    countryNameFromCode(countryCode) ||
    (
      normalizeCountryCode(rawCountry)
        ? ""
        : rawCountry
    )

  return {
    country,
    countryCode
  }
}

function normalizeText(value = "") {
  return String(value || "")
    .trim()
    .replace(/\s+/g, " ")
}

function escapeRegExp(value = "") {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function buildIPIntel(raw = {}, source = "unknown") {
  const asn = normalizeASN(raw.asn)
  const rawOrg = normalizeText(raw.org || raw.provider || raw.isp)
  const org =
    asn
      ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim()
      : rawOrg
  const {
    country,
    countryCode
  } = normalizeCountry(raw)
  const city = normalizeText(raw.city)
  const region = normalizeText(raw.region || raw.regionName)
  const provider = normalizeText(raw.provider || org)
  const lookupText = `${org} ${asn}`
  const datacenterMatch = lookupText.match(DATACENTER_REGEX)
  const datacenterProvider = datacenterMatch?.[0] || ""

  return {
    org,
    asn,
    country,
    countryCode,
    city,
    region,
    provider,
    datacenter: !!datacenterMatch,
    vpn: !!raw.vpn,
    proxy: !!raw.proxy,
    isDatacenter: !!datacenterMatch,
    datacenterProvider,
    datacenterProviderKey: getDatacenterProviderKey(datacenterProvider),
    source,
    lookupFailed: false
  }
}

function isValidIPIntel(intel) {
  return !!(
    intel &&
    (
      intel.org ||
      intel.asn
    )
  )
}

function getIPIntelProviderState(provider) {
  const state =
    ipIntelProviderHealth.get(provider) || {
      failures: 0,
      disabledUntil: 0
    }

  if (state.disabledUntil && now() >= state.disabledUntil) {
    state.failures = 0
    state.disabledUntil = 0
    ipIntelProviderHealth.set(provider, state)
  }

  return state
}

function isIPIntelProviderAvailable(provider) {
  return !getIPIntelProviderState(provider).disabledUntil
}

function markIPIntelProviderSuccess(provider) {
  ipIntelProviderHealth.set(provider, {
    failures: 0,
    disabledUntil: 0
  })
}

function markIPIntelProviderFailure(provider, err) {
  const state = getIPIntelProviderState(provider)
  const failures = state.failures + 1
  const disabledUntil =
    failures >= IP_INTEL_FAILURE_LIMIT
      ? now() + IP_INTEL_PROVIDER_COOLDOWN
      : 0

  ipIntelProviderHealth.set(provider, {
    failures,
    disabledUntil
  })

  console.error(
    "[IP INTEL PROVIDER ERROR]",
    provider,
    err?.message || err
  )
}

async function fetchJsonWithTimeout(url, provider) {
  const controller = new AbortController()
  const timer = setTimeout(
    () => controller.abort(),
    IP_INTEL_PROVIDER_TIMEOUT
  )

  try {
    const response = await fetchFn(url, {
      signal: controller.signal,
      headers: {
        "user-agent": "faucet-server/2.0"
      }
    })

    if (!response.ok) {
      throw new Error(`${provider} HTTP ${response.status}`)
    }

    return response.json()
  } finally {
    clearTimeout(timer)
  }
}

const IP_INTEL_PROVIDERS = [
  {
    name: "ipinfo",
    async lookup(ip) {
      const suffix =
        IPINFO_TOKEN
          ? `?token=${encodeURIComponent(IPINFO_TOKEN)}`
          : ""
      const data =
        await fetchJsonWithTimeout(
          `https://ipinfo.io/${encodeURIComponent(ip)}/json${suffix}`,
          "ipinfo"
        )

      if (data.error) {
        throw new Error(data.error?.message || "ipinfo invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn || data.org,
        countryCode: data.country,
        city: data.city,
        region: data.region
      }, "ipinfo")
    }
  },
  {
    name: "ipapi",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
          "ipapi"
        )

      if (data.error) {
        throw new Error(data.reason || "ipapi invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn,
        country: data.country_name,
        countryCode: data.country_code || data.country,
        city: data.city,
        region: data.region
      }, "ipapi")
    }
  },
  {
    name: "ipwhois",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipwho.is/${encodeURIComponent(ip)}`,
          "ipwhois"
        )

      if (data.success === false) {
        throw new Error(data.message || "ipwhois invalid response")
      }

      return buildIPIntel({
        org: data.connection?.org || data.connection?.isp,
        asn: data.connection?.asn,
        country: data.country,
        countryCode: data.country_code,
        city: data.city,
        region: data.region
      }, "ipwhois")
    }
  },
  {
    name: "ipregistry",
    isConfigured() {
      return !!(
        process.env.IPREGISTRY_KEY ||
        process.env.IPREGISTRY_API_KEY
      )
    },
    async lookup(ip) {
      const key = process.env.IPREGISTRY_KEY || process.env.IPREGISTRY_API_KEY
      const data =
        await fetchJsonWithTimeout(
          `https://api.ipregistry.co/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}`,
          "ipregistry"
        )

      if (data.code || data.message) {
        throw new Error(data.message || "ipregistry invalid response")
      }

      return buildIPIntel({
        org:
          data.connection?.organization ||
          data.company?.name ||
          data.carrier?.name,
        asn: data.connection?.asn,
        country:
          data.location?.country?.name ||
          data.location?.country?.code,
        countryCode: data.location?.country?.code,
        city: data.location?.city,
        region:
          data.location?.region?.name ||
          data.location?.region?.code
      }, "ipregistry")
    }
  }
]

function getIPIntelProviderOrder() {
  return IP_INTEL_PROVIDERS
}

function intelFromSQLiteRow(row) {
  return buildIPIntel({
    org: row.org,
    asn: row.asn,
    country: row.country,
    countryCode: row.country_code,
    city: row.city,
    region: row.region,
    provider: row.provider
  }, row.source || "sqlite")
}

function logIPIntelLookup(info) {
  console.log("[IP INTEL]", {
    provider: info.provider || "",
    source: info.source || "",
    memoryCache: !!info.memoryCache,
    sqliteCache: !!info.sqliteCache,
    fallback: info.fallback || "",
    lookupTime: `${info.lookupTime || 0}ms`
  })
}

function getDatacenterLimitInfo(network, intel) {
  const datacenterProvider =
    intel.datacenterProvider ||
    intel.org ||
    intel.asn ||
    "unknown"

  const datacenterLimitKey =
    `DC:${network}:${intel.datacenterProviderKey || getDatacenterProviderKey(datacenterProvider)}`

  return {
    datacenterProvider,
    datacenterLimitKey
  }
}

function getDatacenterProviderCount(datacenterLimitKey, network) {
  const row =
    stmtCountDatacenterProviderLog.get(
      network,
      datacenterLimitKey,
      now() - DATACENTER_PROVIDER_WINDOW
    ) || {
      total: 0
    }

  return Number(row.total || 0)
}

function isDatacenterProviderLimited(datacenterLimitKey, network) {
  return (
    getDatacenterProviderCount(datacenterLimitKey, network) >=
    DATACENTER_PROVIDER_LIMIT
  )
}

/* =========================
DATACENTER FAST PATH
========================= */
function handleDatacenterRequest({
  ip,
  network,
  intel,
  datacenterProvider,
  datacenterLimitKey
}) {
  const providerCount =
    getDatacenterProviderCount(
      datacenterLimitKey,
      network
    )

  logThreat(
    ip,
    network,
    "datacenter-ip",
    datacenterProvider
  )

  if (providerCount < DATACENTER_PROVIDER_LIMIT) {
    return {
      blocked: false,
      providerCount
    }
  }

  logThreat(
    ip,
    network,
    "provider-limit",
    datacenterLimitKey
  )

  safeNotify(
    "notifyProviderLimit",
    {
      provider: datacenterProvider,
      providerOrg: intel.org || "",
      asn: intel.asn || "",
      limitKey: datacenterLimitKey,
      ip,
      network,
      country: intel.country,
      city: intel.city,
      requestCount: providerCount,
      limit: DATACENTER_PROVIDER_LIMIT
    }
  )

  return {
    blocked: true,
    code: "PROVIDER_LIMIT",
    providerCount
  }
}

/* =========================
RESIDENTIAL FLOW
========================= */
async function processResidentialRequest({
  rawIP,
  ip,
  network,
  intel,
  address
}) {
  const cluster =
    trackAttackCluster(
      intel.org || "unknown",
      intel.city || "unknown",
      ip,
      address
    )

  if (
    cluster.wallets >= 5 &&
    cluster.ips >= 5
  ) {
    shieldState.until =
      now() + 15000

    logThreat(
      ip,
      network,
      "attack-cluster",
      JSON.stringify(cluster)
    )

    safeNotify(
      "notifyThreat",
      {
        type: "attack-cluster",
        ip,
        network,
        detail: cluster
      }
    )

    return {
      blocked: true,
      code: "FAUCET_BUSY"
    }
  }

  const threatScore = getThreatScore(ip)
  const logs = (ipRequests.get(ip) || []).filter(
    item => now() - item < IP_WINDOW
  )

  const isUnknownProvider =
    intel.lookupFailed ||
    !intel.org ||
    !intel.asn

  const isUnknownBurst =
    isUnknownProvider &&
    logs.length + 1 >= 2

  if (isUnknownProvider) {
    logThreat(
      ip,
      network,
      "unknown-provider",
      rawIP
    )
  }

  if (logs.length >= MAX_BURST) {
    logThreat(ip, network, "burst-spam", `burst=${logs.length}`)
    safeNotify("notifyAbuse", ip, "burst", logs.length)
    addThreatScore(ip, 2)

    return {
      blocked: true,
      code: "TOO_MANY_REQUESTS",
      statusCode: 429
    }
  }

  logs.push(now())
  ipRequests.set(ip, logs)

  const addressCount = trackIPAddresses(ip, address)
  const level = getIPLevel(addressCount)

  if (level === "warning") {
    await sleep(600)
  }

  if (threatScore >= 5) {
    await sleep(1500)
  }

  if (level === "abuse" || threatScore >= 8) {
    logThreat(ip, network, "multi-wallet", `wallets=${addressCount}`)
    safeNotify("notifyAbuse", ip, "multi-wallet", addressCount)

    return {
      blocked: true,
      code: "MULTI_WALLET"
    }
  }

  return {
    blocked: false,
    isUnknownProvider,
    isUnknownBurst
  }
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
IP INTEL
========================= */
async function getIPIntel(ip) {
  const startedAt = now()
  const lookupIP = normalizeLookupIP(ip)
  const cacheKey = normalizeIP(lookupIP) || lookupIP
  const failedProviders = []

  try {
    const cached = ipIntelCache.get(cacheKey)

    if (cached && now() - cached.time < IP_INTEL_CACHE_TTL) {
      logIPIntelLookup({
        provider: cached.data.source,
        source: cached.data.source,
        memoryCache: true,
        sqliteCache: false,
        lookupTime: now() - startedAt
      })

      return cached.data
    }

    const sqliteCached = stmtGetIPCache.get(cacheKey)

    if (
      sqliteCached &&
      now() - Number(sqliteCached.updated_at || 0) < IP_INTEL_SQLITE_TTL
    ) {
      const intel = intelFromSQLiteRow(sqliteCached)

      ipIntelCache.set(cacheKey, {
        data: intel,
        time: now()
      })

      logIPIntelLookup({
        provider: intel.source,
        source: intel.source,
        memoryCache: false,
        sqliteCache: true,
        lookupTime: now() - startedAt
      })

      return intel
    }

    for (const provider of getIPIntelProviderOrder()) {
      if (
        typeof provider.isConfigured === "function" &&
        !provider.isConfigured()
      ) {
        failedProviders.push(`${provider.name}:not-configured`)
        continue
      }

      if (!isIPIntelProviderAvailable(provider.name)) {
        failedProviders.push(`${provider.name}:cooldown`)
        continue
      }

      try {
        const intel = await provider.lookup(lookupIP)

        if (!isValidIPIntel(intel)) {
          throw new Error(`${provider.name} invalid response`)
        }

        markIPIntelProviderSuccess(provider.name)

        ipIntelCache.set(cacheKey, {
          data: intel,
          time: now()
        })

        stmtUpsertIPCache.run(
          cacheKey,
          intel.org || "",
          intel.asn || "",
          intel.country || "",
          intel.countryCode || "",
          intel.city || "",
          intel.region || "",
          intel.provider || intel.org || "",
          intel.source || provider.name,
          now()
        )

        logIPIntelLookup({
          provider: provider.name,
          source: intel.source,
          memoryCache: false,
          sqliteCache: false,
          fallback: failedProviders.join(","),
          lookupTime: now() - startedAt
        })

        return intel
      } catch (err) {
        failedProviders.push(provider.name)
        markIPIntelProviderFailure(provider.name, err)
      }
    }

    throw new Error(
      `All IP intel providers failed: ${failedProviders.join(",")}`
    )
  } catch (err) {
    console.error("[IP INTEL ERROR]", err.message)

    const failedIntel = {
      org: "",
      asn: "",
      country: "",
      countryCode: "",
      city: "",
      region: "",
      provider: "",
      datacenter: false,
      vpn: false,
      proxy: false,
      isDatacenter: false,
      datacenterProvider: "",
      datacenterProviderKey: "",
      source: "",
      lookupFailed: true
    }

    logIPIntelLookup({
      provider: "",
      source: "",
      memoryCache: false,
      sqliteCache: false,
      fallback: failedProviders.join(","),
      lookupTime: now() - startedAt
    })

    return failedIntel
  }
}

function canNotifyDatacenter(ip) {
  const last = datacenterAlertCooldown.get(ip)

  if (last && now() - last < DATACENTER_ALERT_TTL) {
    return false
  }

  datacenterAlertCooldown.set(ip, now())
  return true
}

/* =========================
WALLET LOCK
========================= */
function lockWallet(address) {
  const current = walletLocks.get(address)

  if (current && now() - current < ADDRESS_LOCK_TTL) {
    return false
  }

  walletLocks.set(address, now())
  return true
}

function unlockWallet(address) {
  walletLocks.delete(address)
}

/* =========================
RPC MANAGER
========================= */


  async function verifyTurnstile(token, ip) {
    const params = new URLSearchParams({ secret: String(process.env.TURNSTILE_SECRET || ""), response: String(token || ""), remoteip: String(ip || "") })
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 10000)
    try {
      const response = await fetchFn("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: params, signal: controller.signal })
      return response.ok && !!(await response.json()).success
    } finally { clearTimeout(timer) }
  }

  async function verifyHCaptcha(token, ip) {
    const params = new URLSearchParams({ secret: String(process.env.HCAPTCHA_SECRET_KEY || ""), sitekey: String(process.env.HCAPTCHA_SITEKEY || ""), response: String(token || ""), remoteip: String(ip || "") })
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 10000)
    try {
      const response = await fetchFn("https://api.hcaptcha.com/siteverify", { method: "POST", body: params, signal: controller.signal })
      return response.ok && !!(await response.json()).success
    } finally { clearTimeout(timer) }
  }

  return {
    normalizeIP, normalizeProviderKey, getDatacenterProviderKey, addThreatScore,
    getThreatScore, logThreat, trackIPAddresses, trackAttackCluster, getIPLevel,
    trackASN, getIPIntel, getDatacenterLimitInfo, getDatacenterProviderCount,
    isDatacenterProviderLimited, handleDatacenterRequest, processResidentialRequest,
    canNotifyDatacenter, lockWallet, unlockWallet, verifyTurnstile, verifyHCaptcha
  }
}


function createStarknetSecurity({
  config,
  statements,
  state,
  fetchFn,
  now = () => Date.now(),
  todayUTC = () => new Date().toISOString().slice(0, 10)
} = {}) {
  const {
    ADDRESS_LOCK_TTL, ADDRESS_WINDOW, ATTACK_CLUSTER_WINDOW_MS,
    CAPTCHA_TIMEOUT_MS, DATACENTER_ALERT_TTL, DATACENTER_PROVIDER_WINDOW,
    DATACENTER_REGEX, IPINFO_TOKEN, IP_INTEL_CACHE_TTL,
    IP_INTEL_FAILURE_LIMIT, IP_INTEL_PROVIDER_COOLDOWN,
    IP_INTEL_PROVIDER_TIMEOUT, IP_INTEL_SQLITE_TTL, IP_WINDOW, MAX_BURST,
    MULTI_WALLET_ABUSE_LIMIT, MULTI_WALLET_WARNING_LIMIT
  } = config
  const {
    stmtCountASNLog, stmtCountDatacenterProviderLog, stmtGetIPCache,
    stmtInsertASNLog, stmtInsertThreatLog, stmtUpsertIPCache
  } = statements
  const {
    walletLocks, burstLogs, threatScores, ipAddressMap, ipIntelCache,
    ipIntelProviderHealth, datacenterAlertCooldown, attackClusters, shieldState
  } = state

  function isShieldActive() {
    return now() < shieldState.until
  }

  function activateShield(durationMs) {
    shieldState.until = now() + Number(durationMs || 0)
  }

function lockWallet(address) {
  const lockedAt = walletLocks.get(address)
  if (lockedAt && now() - lockedAt < ADDRESS_LOCK_TTL) return false
  walletLocks.set(address, now())
  return true
}

function unlockWallet(address) { walletLocks.delete(address) }

function isBurstLimited(ip) {
  const recent = (burstLogs.get(ip) || []).filter(time => now() - time < IP_WINDOW)
  if (recent.length >= MAX_BURST) return true
  recent.push(now())
  burstLogs.set(ip, recent)
  return false
}

function recordThreat(ip, type, detail = "", score = 1) {
  const key = String(ip || "unknown")
  const next = (threatScores.get(key) || 0) + score
  threatScores.set(key, next)
  stmtInsertThreatLog.run(key, type, String(detail).slice(0, 500), now())
  return next
}

function normalizeIP(value = "") {
  let ip = String(value || "").trim().replace(/^::ffff:/, "")
  if (!ip || net.isIP(ip) !== 6) return ip
  const [leftText, rightText] = ip.split("::")
  const left = leftText ? leftText.split(":") : []
  const right = rightText ? rightText.split(":") : []
  const sections = ip.includes("::") ? [...left, ...Array(8 - left.length - right.length).fill("0"), ...right] : ip.split(":")
  return sections.map(item => String(item || "0").toLowerCase().padStart(4, "0")).slice(0, 4).join(":")
}

function normalizeText(value = "") { return String(value || "").trim().replace(/\s+/g, " ") }
function escapeRegExp(value = "") { return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") }
function normalizeASN(value = "") {
  const text = String(value || "").trim()
  const match = text.match(/AS\d+/i) || text.match(/\b\d+\b/)
  if (!match) return text
  const asn = String(match[0]).toUpperCase()
  return asn.startsWith("AS") ? asn : `AS${asn}`
}

function providerKey(value = "") {
  return String(value || "unknown").toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "unknown"
}

function getDatacenterProviderKey(value = "") {
  const key = providerKey(value)
  const aliases = {
    "amazon-web-services": "aws", amazon: "aws", aws: "aws",
    gcp: "google", "google-cloud": "google", google: "google",
    microsoft: "azure", azure: "azure", oci: "oracle", "oracle-cloud": "oracle", oracle: "oracle",
    ovhcloud: "ovh", ovh: "ovh", "1-1": "ionos", ionos: "ionos",
    "pq-hosting": "pq-host", "pq-host": "pq-host", contabo: "contabo",
    hetzner: "hetzner", digitalocean: "digitalocean", vultr: "vultr", linode: "linode", akamai: "akamai"
  }
  return aliases[key] || key
}

const countryDisplayNames =
  typeof Intl !== "undefined" && Intl.DisplayNames
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null

function normalizeCountryCode(value = "") {
  const code = String(value || "").trim().toUpperCase()
  return /^[A-Z]{2}$/.test(code) ? code : ""
}

function normalizeCountry(raw = {}) {
  const explicitCode = normalizeCountryCode(raw.countryCode || raw.country_code)
  const rawCountry = String(raw.country || raw.countryName || raw.country_name || "").trim()
  const countryCode = explicitCode || normalizeCountryCode(rawCountry)
  let country = normalizeCountryCode(rawCountry) ? "" : rawCountry
  if (countryCode && countryDisplayNames) {
    try { country = countryDisplayNames.of(countryCode) || rawCountry } catch (_) {}
  }
  return { country, countryCode }
}

function buildIPIntel(raw = {}, source = "unknown") {
  const asn = normalizeASN(raw.asn)
  const rawOrg = normalizeText(raw.org || raw.provider || raw.isp)
  const org = asn ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim() : rawOrg
  const { country, countryCode } = normalizeCountry(raw)
  const lookupText = `${org} ${asn}`
  const match = lookupText.match(DATACENTER_REGEX)
  const datacenterProvider = match?.[0] || ""
  return {
    org, asn, country, countryCode,
    city: normalizeText(raw.city), region: normalizeText(raw.region || raw.regionName),
    provider: normalizeText(raw.provider || org), isDatacenter: !!match,
    datacenterProvider, datacenterProviderKey: getDatacenterProviderKey(datacenterProvider),
    vpn: !!raw.vpn, proxy: !!raw.proxy,
    source, lookupFailed: false
  }
}

function failedIntel() {
  return { org: "", asn: "", country: "", countryCode: "", city: "", region: "", provider: "", isDatacenter: false, datacenterProvider: "", datacenterProviderKey: "", source: "", lookupFailed: true }
}

async function fetchJsonWithTimeout(url, label) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), IP_INTEL_PROVIDER_TIMEOUT)
  try {
    const response = await fetchFn(url, { signal: controller.signal, headers: { "user-agent": "faucet-server/2.0" } })
    if (!response.ok) throw new Error(`${label} HTTP ${response.status}`)
    return response.json()
  } finally { clearTimeout(timer) }
}

function isValidIPIntel(intel) { return Boolean(intel && (intel.org || intel.asn)) }

function getIPIntelProviderState(providerName) {
  const state = ipIntelProviderHealth.get(providerName) || { failures: 0, disabledUntil: 0 }
  if (state.disabledUntil && now() >= state.disabledUntil) {
    state.failures = 0
    state.disabledUntil = 0
    ipIntelProviderHealth.set(providerName, state)
  }
  return state
}

function isIPIntelProviderAvailable(providerName) {
  return !getIPIntelProviderState(providerName).disabledUntil
}

function markIPIntelProviderSuccess(providerName) {
  ipIntelProviderHealth.set(providerName, { failures: 0, disabledUntil: 0 })
}

function markIPIntelProviderFailure(providerName, error) {
  const state = getIPIntelProviderState(providerName)
  const failures = state.failures + 1
  const disabledUntil = failures >= IP_INTEL_FAILURE_LIMIT ? now() + IP_INTEL_PROVIDER_COOLDOWN : 0
  ipIntelProviderHealth.set(providerName, { failures, disabledUntil })
  console.error("[IP INTEL PROVIDER ERROR]", providerName, error?.message || error)
}

async function lookupIPIntel(ip) {
  const providers = [
    {
      name: "ipinfo",
      async lookup() {
        const suffix = IPINFO_TOKEN ? `?token=${encodeURIComponent(IPINFO_TOKEN)}` : ""
        const data = await fetchJsonWithTimeout(`https://ipinfo.io/${encodeURIComponent(ip)}/json${suffix}`, "ipinfo")
        if (data.error) throw new Error(data.error?.message || "ipinfo invalid response")
        return buildIPIntel({ org: data.org, asn: data.asn || data.org, countryCode: data.country, city: data.city, region: data.region }, "ipinfo")
      }
    },
    {
      name: "ipapi",
      async lookup() {
        const data = await fetchJsonWithTimeout(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, "ipapi")
        if (data.error) throw new Error(data.reason || "ipapi invalid response")
        return buildIPIntel({ org: data.org, asn: data.asn, country: data.country_name, countryCode: data.country_code || data.country, city: data.city, region: data.region }, "ipapi")
      }
    },
    {
      name: "ipwhois",
      async lookup() {
      const data = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, "ipwhois")
      if (data.success === false) throw new Error(data.message || "ipwhois invalid response")
      return buildIPIntel({ org: data.connection?.org || data.connection?.isp, asn: data.connection?.asn, country: data.country, countryCode: data.country_code, city: data.city, region: data.region }, "ipwhois")
      }
    },
    {
      name: "ipregistry",
      isConfigured: () => Boolean(process.env.IPREGISTRY_KEY || process.env.IPREGISTRY_API_KEY),
      async lookup() {
        const key = process.env.IPREGISTRY_KEY || process.env.IPREGISTRY_API_KEY
        const data = await fetchJsonWithTimeout(`https://api.ipregistry.co/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}`, "ipregistry")
        if (data.code || data.message) throw new Error(data.message || "ipregistry invalid response")
        return buildIPIntel({
          org: data.connection?.organization || data.company?.name || data.carrier?.name,
          asn: data.connection?.asn,
          country: data.location?.country?.name || data.location?.country?.code,
          countryCode: data.location?.country?.code,
          city: data.location?.city,
          region: data.location?.region?.name || data.location?.region?.code
        }, "ipregistry")
      }
    }
  ]
  let lastError = null
  for (const provider of providers) {
    if (provider.isConfigured && !provider.isConfigured()) continue
    if (!isIPIntelProviderAvailable(provider.name)) continue
    try {
      const intel = await provider.lookup()
      if (!isValidIPIntel(intel)) throw new Error("IP intelligence response had no organization or ASN")
      markIPIntelProviderSuccess(provider.name)
      return intel
    } catch (error) {
      lastError = error
      markIPIntelProviderFailure(provider.name, error)
    }
  }
  throw lastError || new Error("No IP intelligence provider available")
}

async function getIPIntel(rawIP) {
  const lookupIP = String(rawIP || "").replace(/^::ffff:/, "")
  const key = normalizeIP(lookupIP) || lookupIP
  const cached = ipIntelCache.get(key)
  if (cached && now() - cached.time < IP_INTEL_CACHE_TTL) return cached.data
  const stored = stmtGetIPCache.get(key)
  if (stored && now() - Number(stored.updated_at || 0) < IP_INTEL_SQLITE_TTL) {
    const intel = buildIPIntel({ org: stored.org, asn: stored.asn, country: stored.country, countryCode: stored.country_code, city: stored.city, region: stored.region, provider: stored.provider }, stored.source || "sqlite")
    ipIntelCache.set(key, { data: intel, time: now() })
    return intel
  }
  try {
    const intel = await lookupIPIntel(lookupIP)
    ipIntelCache.set(key, { data: intel, time: now() })
    stmtUpsertIPCache.run(key, intel.org, intel.asn, intel.country, intel.countryCode, intel.city, intel.region, intel.provider, intel.source, now())
    return intel
  } catch (error) {
    console.error("[IP INTEL ERROR]", error.message)
    return failedIntel()
  }
}

function trackIPAddresses(ip, address) {
  const records = (ipAddressMap.get(ip) || []).filter(item => now() - item.time < ADDRESS_WINDOW)
  if (!records.some(item => item.address === address)) records.push({ address, time: now() })
  ipAddressMap.set(ip, records)
  return records.length
}

function getIPLevel(count) {
  if (count <= MULTI_WALLET_WARNING_LIMIT) return "normal"
  if (count <= MULTI_WALLET_ABUSE_LIMIT) return "warning"
  return "abuse"
}

function trackASN(asn, address) {
  if (!asn) return 0
  const day = todayUTC()
  stmtInsertASNLog.run(asn, address, day, now())
  return Number(stmtCountASNLog.get(asn, day)?.total || 0)
}

function trackAttackCluster(providerName, city, ip, address) {
  const key = `${providerName}|${city}`
  const rows = (attackClusters.get(key) || []).filter(
    item => now() - item.time < ATTACK_CLUSTER_WINDOW_MS
  )
  rows.push({ ip, address, time: now() })
  attackClusters.set(key, rows)
  return { ips: new Set(rows.map(item => item.ip)).size, wallets: new Set(rows.map(item => item.address)).size, requests: rows.length }
}

function getDatacenterProviderCount(key) {
  return Number(stmtCountDatacenterProviderLog.get(key, now() - DATACENTER_PROVIDER_WINDOW)?.total || 0)
}

function canNotifyDatacenter(ip) {
  const last = datacenterAlertCooldown.get(ip)
  if (last && now() - last < DATACENTER_ALERT_TTL) return false
  datacenterAlertCooldown.set(ip, now())
  return true
}

async function verifyHCaptcha(token, ip) {
  const params = new URLSearchParams({
    secret: process.env.HCAPTCHA_SECRET_KEY,
    sitekey: process.env.HCAPTCHA_SITEKEY,
    response: token,
    remoteip: ip
  })
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), CAPTCHA_TIMEOUT_MS)
  try {
    const response = await fetchFn("https://api.hcaptcha.com/siteverify", {
      method: "POST",
      body: params,
      signal: controller.signal
    })
    if (!response.ok) throw new Error(`hCaptcha HTTP ${response.status}`)
    return Boolean((await response.json()).success)
  } finally {
    clearTimeout(timer)
  }
}



  return {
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
  }
}


function createClaimSecurityRunner({
  engine,
  config,
  helpers,
  getMonitor = () => ({}),
  isVerified,
  validateAddress,
  getClaim,
  getIPLog,
  getProviderCount,
  notifyProviderLimit,
  persistentState,
  getSharedProviderLedger = getSharedDatacenterLedger,
  getDeviceSecurity = getSharedDeviceSecurity,
  now = () => Date.now(),
  todayUTC = () => new Date().toISOString().slice(0, 10),
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
} = {}) {
  const reject = (error, statusCode = 200, extra = {}) => ({ blocked: true, error, statusCode, extra })

  return async function runClaimSecurity(req) {
    const {
      shieldState, enabled, cooldown, maxClaims, ipDailyLimit,
      unknownProviderDailyLimit, unknownProviderBurstLimit, maxBurst,
      ipWindowMs, providerLimit, datacenterWindowMs,
      clusterWalletLimit, clusterIPLimit, shieldModeMs,
      datacenterDelayMs, multiWalletWarningDelayMs,
      threatDelayScore, threatDelayMs, threatBlockScore, threatDecayMs,
      walletLockTtlMs
    } = config
    const monitor = getMonitor()
    // Some engines construct this runner before their adapter bindings are
    // initialized. A lazy provider prevents temporal-dead-zone failures while
    // still resolving the same helpers for each request.
    const resolvedHelpers = typeof helpers === "function" ? helpers() : helpers
    const { normalizeIP, getIPIntel, getDatacenterProviderKey, logThreat,
      addThreatScore, getThreatScore, trackAttackCluster, canNotifyDatacenter,
      trackIPAddresses, getIPLevel, verifyHCaptcha, trackASN, lockWallet, unlockWallet,
      ipRequests } = resolvedHelpers

    if (persistentState ? persistentState.isShieldActive() : now() < shieldState.until) {
      return reject("Faucet is temporarily busy. Please try again shortly.")
    }
    if (enabled !== 1) return reject("This network is temporarily unavailable.")

    const rawIP = String(req.ip || "")
    const ip = normalizeIP(rawIP)
    let address = String(req.body?.address || "").trim()
    const token = String(req.body?.token || "").trim()
    const userAgent = String(req.headers?.["user-agent"] || "")

    if (!isVerified(req)) {
      const intel = await getIPIntel(rawIP)
      const provider = intel.datacenterProvider || intel.org || intel.asn || ""
      const limitKey = intel.isDatacenter ? `DC:${engine}:${intel.datacenterProviderKey || getDatacenterProviderKey(provider)}` : ""
      logThreat(ip, "invalid-session", "missing verify cookie")
      monitor.notifyThreat?.({ ip, type: "invalid-session", detail: "missing verify cookie", provider, asn: intel.asn || "", country: intel.country || "", city: intel.city || "", limitKey })
      return reject("Please verify again.", 403)
    }

    const persistentRate = persistentState?.takeRate("claim", ip, maxBurst, ipWindowMs)
    const logs = persistentRate ? [] : (ipRequests.get(ip) || []).filter(time => now() - time < ipWindowMs)
    const requestCount = persistentRate ? persistentRate.count : logs.length + 1
    if (persistentRate ? !persistentRate.allowed : logs.length >= maxBurst) {
      logThreat(ip, "burst-spam", `burst=${logs.length}`)
      if (persistentState) persistentState.addThreatScore(ip, 2, threatDecayMs)
      addThreatScore(ip, 2)
      monitor.notifyAbuse?.(ip, "burst", persistentRate?.count || logs.length)
      return reject("Too many requests. Please wait a moment.", 429)
    }
    if (!persistentRate) {
      logs.push(now())
      ipRequests.set(ip, logs)
    }

    if (!address) return reject("Wallet required")
    const addressValidation = await validateAddress(address)
    if (!addressValidation) {
      logThreat(ip, "invalid-wallet", address)
      monitor.notifyThreat?.({ ip, type: "invalid-wallet", detail: address })
      monitor.notifyAbuse?.(ip, "invalid-wallet", 1)
      return reject("Invalid wallet address")
    }
    if (typeof addressValidation === "string") address = addressValidation
    if (!token) return reject("Captcha required")
    if (userAgent.length < 10 || /\bbot\b/i.test(userAgent)) {
      logThreat(ip, "invalid-user-agent", userAgent)
      if (persistentState) persistentState.addThreatScore(ip, 2, threatDecayMs)
      addThreatScore(ip, 2)
      monitor.notifyThreat?.({ ip, type: "invalid-user-agent", detail: userAgent })
      return reject("We could not verify this browser. Please refresh and try again.")
    }

    const deviceDecision = getDeviceSecurity().check({
      userAgent,
      clientHints: req.headers || {},
      ip,
      network: engine
    })
    if (deviceDecision.threat) {
      const device = deviceDecision.deviceInfo || {}
      const retryAfterMs = Number(deviceDecision.retryAfterMs || 0)
      const detail = [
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
      ].join("\n")
      logThreat(ip, "device-adaptive", detail)
      monitor.notifyThreat?.({
        ip,
        network: engine,
        type: "device-adaptive",
        detail,
        limitKey: `${deviceDecision.notificationKey}:${deviceDecision.action}`,
        requestCount: deviceDecision.eventCount,
        cooldownUntil: retryAfterMs ? now() + retryAfterMs : 0
      })
    }
    if (deviceDecision.blocked) {
      return reject("Please wait before making another request.", 200, {
        code: deviceDecision.code,
        cooldownMs: deviceDecision.retryAfterMs,
        cooldown: Math.ceil(deviceDecision.retryAfterMs / 60000),
        deviceAdaptive: true
      })
    }

    const detectedIntel = await getIPIntel(rawIP)
    const datacenterPolicy = getDatacenterPolicyConfig()
    const datacenterPolicyMode = datacenterPolicy.mode
    const datacenterPolicyActive = datacenterPolicyMode === 1
    const datacenterDetected = !!detectedIntel.isDatacenter
    const datacenterProvider = detectedIntel.datacenterProvider || detectedIntel.org || detectedIntel.asn || "unknown"
    const datacenterLimitKey = buildDatacenterLimitKey({
      engine,
      intel: detectedIntel,
      provider: datacenterProvider,
      getProviderKey: getDatacenterProviderKey,
      policy: datacenterPolicy
    })
    let providerLedger = null
    if (datacenterDetected && datacenterPolicyActive && !datacenterPolicy.networkLimitEnabled) {
      try {
        providerLedger = getSharedProviderLedger()
      } catch (error) {
        console.error("[SHARED DATACENTER LEDGER ERROR]", error.message)
        monitor.notifyError?.(error)
        return reject("Security system is temporarily unavailable.", 503)
      }
    }

    if (datacenterDetected && datacenterPolicyMode === 2) {
      logThreat(ip, "datacenter-faucet-disabled", datacenterProvider)
      monitor.notifyThreat?.({
        ip,
        type: "datacenter-faucet-disabled",
        detail: "datacenter faucet disabled",
        provider: detectedIntel.org || "",
        asn: detectedIntel.asn || "",
        country: detectedIntel.country || "",
        city: detectedIntel.city || "",
        limitKey: datacenterLimitKey
      })
      return reject("DATACENTER_DISABLED")
    }

    // Mode 0 is EVM's normal path. Detection remains visible to monitoring,
    // but no provider quota, delay, penalty score, or mini reward is applied.
    if (datacenterDetected && !datacenterPolicyActive) {
      logThreat(ip, "datacenter-ip", datacenterProvider)
      if (canNotifyDatacenter(ip)) {
        monitor.notifyThreat?.({
          ip,
          type: "datacenter-ip",
          detail: datacenterProvider,
          provider: detectedIntel.org || "",
          asn: detectedIntel.asn || "",
          country: detectedIntel.country || "",
          city: detectedIntel.city || "",
          limitKey: datacenterLimitKey
        })
      }
    }

    // The transaction handlers historically branch on intel.isDatacenter.
    // Normalizing it here lets all 15 engines follow mode 0 without duplicate
    // policy code in their server.js files.
    const intel = datacenterDetected && !datacenterPolicyActive
      ? { ...detectedIntel, isDatacenter: false }
      : detectedIntel
    const getActiveProviderCount = key => providerLedger
      ? providerLedger.count(key)
      : Number(getProviderCount(key) || 0)
    const providerCount = intel.isDatacenter ? getActiveProviderCount(datacenterLimitKey) : 0
    if (intel.isDatacenter && providerCount >= providerLimit) {
      logThreat(ip, "provider-limit", datacenterLimitKey)
      notifyProviderLimit?.({ provider: datacenterProvider, providerOrg: intel.org || "", asn: intel.asn || "", limitKey: datacenterLimitKey, ip, country: intel.country, city: intel.city, requestCount: providerCount, limit: providerLimit })
      return reject("PROVIDER_LIMIT")
    }

    const clusterKey = `${intel.isDatacenter ? datacenterLimitKey : (intel.org || "unknown")}|${intel.city || "unknown"}`
    const cluster = persistentState
      ? {
          ips: persistentState.trackDistinct("cluster-ip", clusterKey, ip, ipWindowMs),
          wallets: persistentState.trackDistinct("cluster-wallet", clusterKey, address, ipWindowMs)
        }
      : trackAttackCluster(intel.isDatacenter ? datacenterLimitKey : (intel.org || "unknown"), intel.city || "unknown", ip, address)
    if (cluster.wallets >= clusterWalletLimit && cluster.ips >= clusterIPLimit) {
      if (persistentState) persistentState.activateShield(shieldModeMs)
      else shieldState.until = now() + shieldModeMs
      logThreat(ip, "attack-cluster", JSON.stringify(cluster))
      monitor.notifyThreat?.({ ip, type: "attack-cluster", detail: cluster, provider: intel.org || "", asn: intel.asn || "", country: intel.country || "", city: intel.city || "", limitKey: intel.isDatacenter ? datacenterLimitKey : "" })
      return reject("Faucet is temporarily busy. Please try again shortly.")
    }
    if (intel.isDatacenter) {
      if (persistentState) persistentState.addThreatScore(ip, 2, threatDecayMs)
      addThreatScore(ip, 2)
      logThreat(ip, "datacenter-ip", datacenterProvider)
      if (canNotifyDatacenter(ip)) monitor.notifyThreat?.({ ip, type: "datacenter-ip", detail: datacenterProvider, provider: intel.org || "", asn: intel.asn || "", country: intel.country || "", city: intel.city || "", limitKey: datacenterLimitKey })
      await sleep(datacenterDelayMs)
    }

    const isUnknownProvider = intel.lookupFailed || !intel.org || !intel.asn
    const isUnknownBurst = isUnknownProvider && requestCount >= unknownProviderBurstLimit
    if (isUnknownProvider) {
      logThreat(ip, "unknown-provider", rawIP)
      monitor.notifyThreat?.({ ip, type: "unknown-provider", detail: rawIP, provider: intel.org || "", asn: intel.asn || "", country: intel.country || "", city: intel.city || "", limitKey: intel.isDatacenter ? datacenterLimitKey : "" })
    }
    const addressCount = persistentState
      ? persistentState.trackDistinct("ip-wallet", ip, address, 24 * 60 * 60 * 1000)
      : trackIPAddresses(ip, address)
    const threatScore = persistentState
      ? persistentState.getThreatScore(ip, threatDecayMs)
      : getThreatScore(ip)
    const level = getIPLevel(addressCount)
    if (level === "warning") await sleep(multiWalletWarningDelayMs)
    if (threatScore >= threatDelayScore && !intel.isDatacenter) await sleep(threatDelayMs)
    if (level === "abuse" || threatScore >= threatBlockScore) {
      logThreat(ip, "multi-wallet", `wallets=${addressCount}`)
      monitor.notifyAbuse?.(ip, "multi-wallet", addressCount)
      return reject("Too many requests from this network. Please try again later.")
    }
    if (!(await verifyHCaptcha(token, rawIP))) {
      if (persistentState) persistentState.addThreatScore(ip, 1, threatDecayMs)
      addThreatScore(ip, 1)
      logThreat(ip, "captcha-failed", "hCaptcha verification failed")
      monitor.notifyThreat?.({ ip, type: "captcha-failed", detail: "hCaptcha verification failed" })
      return reject("Verification failed. Please try again.")
    }

    const today = todayUTC()
    trackASN(intel.asn || `IP:${ip}`, address)
    const effectiveLimit = isUnknownProvider ? unknownProviderDailyLimit : ipDailyLimit
    const ipData = getIPLog(ip, today) || { count: 0 }
    if (!intel.isDatacenter && Number(ipData.count || 0) >= effectiveLimit) {
      logThreat(ip, "daily-limit", `count=${ipData.count}`)
      monitor.notifyAbuse?.(ip, "daily-limit", ipData.count)
      return reject("Daily request limit reached for this network.")
    }
    const claim = getClaim(address) || { count: 0, last_claim: 0, day: today }
    if (claim.day !== today) { claim.count = 0; claim.day = today }
    const current = now()
    if (current - Number(claim.last_claim || 0) < cooldown) {
      const remainingMs = cooldown - (current - Number(claim.last_claim || 0))
      return reject("Cooldown", 200, { cooldown: Math.ceil(remainingMs / 60000), cooldownMs: remainingMs, nextClaimAt: Number(claim.last_claim || 0) + cooldown })
    }
    if (Number(claim.count || 0) >= maxClaims) return reject("Daily wallet limit reached.")
    const heldLeases = []
    let heartbeat = null
    let datacenterQuota = null
    const acquireLease = (scope, key, ttlMs) => {
      if (!persistentState) return true
      const leaseId = persistentState.acquireLease(scope, key, ttlMs)
      if (!leaseId) return false
      heldLeases.push([scope, key, leaseId])
      return true
    }
    const releaseClaimLocks = () => {
      if (heartbeat) clearInterval(heartbeat)
      datacenterQuota?.release()
      for (const [scope, key, leaseId] of heldLeases) persistentState?.releaseLease(scope, key, leaseId)
      if (!persistentState) unlockWallet?.(address)
    }
    if (intel.isDatacenter && !acquireLease("provider", datacenterLimitKey, walletLockTtlMs)) {
      return reject("PROVIDER_LIMIT")
    }
    if (intel.isDatacenter && getActiveProviderCount(datacenterLimitKey) >= providerLimit) {
      releaseClaimLocks()
      return reject("PROVIDER_LIMIT")
    }
    if (intel.isDatacenter && providerLedger) {
      datacenterQuota = providerLedger.reserve({
        limitKey: datacenterLimitKey,
        limit: providerLimit,
        windowMs: datacenterWindowMs,
        holdMs: walletLockTtlMs
      })
      if (!datacenterQuota) {
        const count = getActiveProviderCount(datacenterLimitKey)
        logThreat(ip, "provider-limit", datacenterLimitKey)
        notifyProviderLimit?.({ provider: datacenterProvider, providerOrg: intel.org || "", asn: intel.asn || "", limitKey: datacenterLimitKey, ip, country: intel.country, city: intel.city, requestCount: count, limit: providerLimit })
        releaseClaimLocks()
        return reject("PROVIDER_LIMIT")
      }
    }
    if (!acquireLease("ip", ip, walletLockTtlMs)) {
      releaseClaimLocks()
      return reject("A request from this network is already processing.")
    }
    if (persistentState ? !acquireLease("wallet", address, walletLockTtlMs) : !lockWallet(address)) {
      releaseClaimLocks()
      return reject("Your previous request is still processing.")
    }
    // Keep only the transaction-time provider-quota commit for controlled
    // datacenter mode. There is deliberately no persistent per-wallet claim
    // state: locks live only for the current request.
    const commitTransactionQuota = datacenterQuota
      ? transactionRef => {
          if (!datacenterQuota.commit(transactionRef)) {
            throw new Error("Shared datacenter quota could not be committed")
          }
          return true
        }
      : null
    if (persistentState) {
      heartbeat = setInterval(() => {
        for (const [scope, key, leaseId] of heldLeases) {
          persistentState.renewLease(scope, key, leaseId, walletLockTtlMs)
        }
      }, 60 * 1000)
    }

    return {
      blocked: false,
      rawIP,
      ip,
      address,
      userAgent,
      intel,
      datacenterProvider,
      datacenterLimitKey,
      datacenterPolicyMode,
      datacenterPolicyActive,
      datacenterDetected,
      ipData,
      claim,
      current,
      today,
      isUnknownProvider,
      isUnknownBurst,
      commitTransactionQuota,
      releaseClaimLocks
    }
  }
}

function createPersistentSecurityState({ db, engine, now = () => Date.now() } = {}) {
  if (!db || !engine) throw new Error("Persistent security state requires db and engine")

  // WAL is configured by every faucet server. This makes simultaneous worker
  // processes wait briefly for SQLite's write lock rather than failing open.
  db.pragma("busy_timeout = 5000")
  db.exec(`
    CREATE TABLE IF NOT EXISTS security_leases (
      engine TEXT NOT NULL,
      scope TEXT NOT NULL,
      lease_key TEXT NOT NULL,
      lease_id TEXT NOT NULL DEFAULT '',
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (engine, scope, lease_key)
    );
    CREATE TABLE IF NOT EXISTS security_rate_windows (
      engine TEXT NOT NULL,
      bucket TEXT NOT NULL,
      subject TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      count INTEGER NOT NULL,
      PRIMARY KEY (engine, bucket, subject)
    );
    CREATE TABLE IF NOT EXISTS security_threat_scores (
      engine TEXT NOT NULL,
      subject TEXT NOT NULL,
      score INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (engine, subject)
    );
    CREATE TABLE IF NOT EXISTS security_flags (
      engine TEXT NOT NULL,
      flag TEXT NOT NULL,
      value_until INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (engine, flag)
    );
    CREATE TABLE IF NOT EXISTS security_observations (
      engine TEXT NOT NULL,
      bucket TEXT NOT NULL,
      subject TEXT NOT NULL,
      member TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      PRIMARY KEY (engine, bucket, subject, member)
    );
    CREATE INDEX IF NOT EXISTS idx_security_leases_expiry ON security_leases(engine, expires_at);
    CREATE INDEX IF NOT EXISTS idx_security_rates_expiry ON security_rate_windows(engine, expires_at);
    CREATE INDEX IF NOT EXISTS idx_security_scores_updated ON security_threat_scores(engine, updated_at);
    CREATE INDEX IF NOT EXISTS idx_security_observations_expiry ON security_observations(engine, expires_at);
  `)
  try {
    db.exec("ALTER TABLE security_leases ADD COLUMN lease_id TEXT NOT NULL DEFAULT ''")
  } catch (error) {
    if (!/duplicate column/i.test(String(error?.message || ""))) throw error
  }

  // Removed: a persistent claim-attempt row duplicated the normal cooldown
  // and in-request lease, while a failed chain confirmation could leave a
  // wallet blocked. Drop the obsolete table on upgrade as well.
  db.exec("DROP TABLE IF EXISTS security_claim_attempts")

  const acquireLeaseStmt = db.prepare(`
    INSERT INTO security_leases(engine, scope, lease_key, lease_id, expires_at, created_at)
    VALUES(?, ?, ?, ?, ?, ?)
    ON CONFLICT(engine, scope, lease_key) DO UPDATE SET
      lease_id = excluded.lease_id, expires_at = excluded.expires_at, created_at = excluded.created_at
    WHERE security_leases.expires_at <= ?
  `)
  const releaseLeaseStmt = db.prepare(
    "DELETE FROM security_leases WHERE engine = ? AND scope = ? AND lease_key = ? AND lease_id = ?"
  )
  const getRate = db.prepare(
    "SELECT count, expires_at FROM security_rate_windows WHERE engine = ? AND bucket = ? AND subject = ?"
  )
  const takeRateStmt = db.prepare(`
    INSERT INTO security_rate_windows(engine, bucket, subject, expires_at, count)
    VALUES(?, ?, ?, ?, 1)
    ON CONFLICT(engine, bucket, subject) DO UPDATE SET
      count = CASE WHEN security_rate_windows.expires_at <= ? THEN 1 ELSE security_rate_windows.count + 1 END,
      expires_at = CASE WHEN security_rate_windows.expires_at <= ? THEN excluded.expires_at ELSE security_rate_windows.expires_at END
    WHERE security_rate_windows.expires_at <= ? OR security_rate_windows.count < ?
  `)
  const getScore = db.prepare(
    "SELECT score, updated_at FROM security_threat_scores WHERE engine = ? AND subject = ?"
  )
  const addScoreStmt = db.prepare(`
    INSERT INTO security_threat_scores(engine, subject, score, updated_at)
    VALUES(?, ?, ?, ?)
    ON CONFLICT(engine, subject) DO UPDATE SET
      score = CASE WHEN security_threat_scores.updated_at <= ? THEN excluded.score ELSE security_threat_scores.score + excluded.score END,
      updated_at = excluded.updated_at
  `)
  const getFlag = db.prepare("SELECT value_until FROM security_flags WHERE engine = ? AND flag = ?")
  const putFlag = db.prepare("INSERT OR REPLACE INTO security_flags(engine, flag, value_until, updated_at) VALUES(?, ?, ?, ?)")
  const cleanupLeases = db.prepare("DELETE FROM security_leases WHERE engine = ? AND expires_at <= ?")
  const cleanupRates = db.prepare("DELETE FROM security_rate_windows WHERE engine = ? AND expires_at <= ?")
  const cleanupScores = db.prepare("DELETE FROM security_threat_scores WHERE engine = ? AND updated_at <= ?")
  const cleanupObservations = db.prepare("DELETE FROM security_observations WHERE engine = ? AND expires_at <= ?")
  const upsertObservation = db.prepare(`
    INSERT INTO security_observations(engine, bucket, subject, member, expires_at)
    VALUES(?, ?, ?, ?, ?)
    ON CONFLICT(engine, bucket, subject, member) DO UPDATE SET expires_at = excluded.expires_at
  `)
  const countObservations = db.prepare("SELECT COUNT(*) AS total FROM security_observations WHERE engine = ? AND bucket = ? AND subject = ? AND expires_at > ?")
  const renewLeaseStmt = db.prepare("UPDATE security_leases SET expires_at = ? WHERE engine = ? AND scope = ? AND lease_key = ? AND lease_id = ?")

  let lastCleanupAt = 0
  function cleanup() {
    const current = now()
    if (current - lastCleanupAt < 10 * 60 * 1000) return
    lastCleanupAt = current
    cleanupLeases.run(engine, current)
    cleanupRates.run(engine, current)
    cleanupScores.run(engine, current - 7 * 24 * 60 * 60 * 1000)
    cleanupObservations.run(engine, current)
  }

  function acquireLease(scope, key, ttlMs) {
    cleanup()
    const current = now()
    const leaseId = crypto.randomUUID()
    // Claim confirmation can take minutes; this prevents a second broadcast
    // while preserving recovery after a dead process.
    const ttl = Math.max(5 * 60 * 1000, Number(ttlMs || 0))
    try {
      const result = acquireLeaseStmt.run(engine, scope, String(key), leaseId, current + ttl, current, current)
      return result.changes === 1 ? leaseId : ""
    } catch (error) {
      console.error("[SECURITY LEASE ERROR]", error.message)
      return ""
    }
  }

  function takeRate(bucket, subject, limit, windowMs) {
    cleanup()
    const current = now()
    const expiry = current + Math.max(1000, Number(windowMs || 0))
    try {
      const result = takeRateStmt.run(engine, bucket, String(subject), expiry, current, current, current, Number(limit))
      const row = getRate.get(engine, bucket, String(subject))
      if (result.changes === 1) return { allowed: true, count: Number(row?.count || 1), retryAfterMs: 0 }
      return { allowed: false, count: Number(row?.count || limit), retryAfterMs: Math.max(0, Number(row?.expires_at || current) - current) }
    } catch (error) {
      console.error("[SECURITY RATE ERROR]", error.message)
      return { allowed: false, count: Number(limit), retryAfterMs: 1000 }
    }
  }

  function getThreatScore(subject, decayMs) {
    const row = getScore.get(engine, String(subject))
    if (!row || now() - Number(row.updated_at || 0) >= Number(decayMs || 0)) return 0
    return Number(row.score || 0)
  }

  function addThreatScore(subject, points, decayMs) {
    const current = now()
    try {
      addScoreStmt.run(engine, String(subject), Number(points || 0), current, current - Number(decayMs || 0))
      return getThreatScore(subject, decayMs)
    } catch (error) {
      console.error("[SECURITY SCORE ERROR]", error.message)
      return 0
    }
  }

  function trackDistinct(bucket, subject, member, windowMs) {
    const current = now()
    const expiry = current + Math.max(1000, Number(windowMs || 0))
    upsertObservation.run(engine, String(bucket), String(subject), String(member), expiry)
    return Number(countObservations.get(engine, String(bucket), String(subject), current)?.total || 0)
  }

  function renewLease(scope, key, leaseId, ttlMs) {
    if (!leaseId) return false
    const ttl = Math.max(5 * 60 * 1000, Number(ttlMs || 0))
    return renewLeaseStmt.run(now() + ttl, engine, scope, String(key), leaseId).changes === 1
  }

  return {
    acquireLease,
    releaseLease: (scope, key, leaseId) => {
      if (leaseId) releaseLeaseStmt.run(engine, scope, String(key), leaseId)
    },
    takeRate,
    getThreatScore,
    addThreatScore,
    trackDistinct,
    renewLease,
    isShieldActive: () => Number(getFlag.get(engine, "shield")?.value_until || 0) > now(),
    activateShield: durationMs => putFlag.run(engine, "shield", now() + Math.max(1000, Number(durationMs || 0)), now())
  }
}
module.exports = {
  createSecurityService,
  createEngineSecurity,
  createTronSecurity,
  createStarknetSecurity,
  createClaimSecurityRunner,
  createPersistentSecurityState,
  createSharedDatacenterLedger,
  getSharedDatacenterLedgerPath,
  getDatacenterPolicyMode,
  getDatacenterPolicyConfig,
  normalizeIP,
  safeEqual
}
