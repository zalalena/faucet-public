const cron = require("node-cron")
const { ethers } = require("ethers")
const {
  formatDeviceInfo,
  getDeviceActivity,
  formatDeviceActivity
} = require("../../home/services/device")

const ENABLE = require("../config/enable")

/* =========================
FETCH COMPATIBILITY
========================= */
const fetchFn =
  global.fetch ||
  ((...args) =>
    import("node-fetch").then(({ default: fetch }) => fetch(...args)))

const adaptiveFrontGateSummaryState =
  global.__zalalenaAdaptiveFrontGateSummaryState ||
  (global.__zalalenaAdaptiveFrontGateSummaryState = {
    buckets: new Map(),
    timer: null,
    flush: null
  })

module.exports = function ({
  db,
  networks,
  getWallet,
  createProvider,
  refreshProvider,
  threatScores
}) {

  /* =========================
  ALERT CACHE
  ========================= */
  const lastLowBalanceAlert = {}

  const lastAbuseAlert = {}
  const lastRpcAlert = {}
  const lastThreatAlert = {}
  const blockedProviderAlerts = {}

  const rpcFailureCount = {}

  /* =========================
  AUTO REFILL STATE
  ========================= */
  const refillLocks = {}
  const refillLowSince = {}
  const lastRefillPauseAlert = {}

  /* =========================
  CONFIG
  ========================= */
  const LOW_BALANCE_THRESHOLD = Number(
    process.env.LOW_BALANCE_ALERT || 0.03
  )

  const LOW_BALANCE_REMINDER_INTERVAL = Number(
    process.env.LOW_BALANCE_REMINDER_INTERVAL_MS ||
    process.env.LOW_BALANCE_COOLDOWN_MS ||
    60 * 60 * 1000
  )

  const ABUSE_COOLDOWN = Number(
    process.env.ABUSE_COOLDOWN_MS ||
    5 * 60 * 1000
  )

  const THREAT_COOLDOWN = Number(
    process.env.THREAT_COOLDOWN_MS ||
    5 * 60 * 1000
  )

  const CAPTCHA_FAIL_SUMMARY_INTERVAL = Number(
    process.env.CAPTCHA_FAIL_SUMMARY_INTERVAL_MS ||
    60 * 60 * 1000
  )

  const INVALID_SESSION_SUMMARY_INTERVAL = Number(
    process.env.INVALID_SESSION_SUMMARY_INTERVAL_MS ||
    60 * 60 * 1000
  )

  const INVALID_USER_AGENT_SUMMARY_INTERVAL = Number(
    process.env.INVALID_USER_AGENT_SUMMARY_INTERVAL_MS ||
    60 * 60 * 1000
  )

  const ADAPTIVE_FRONT_GATE_SUMMARY_INTERVAL = Math.max(
    1,
    Number(
      process.env.ADAPTIVE_FRONT_GATE_SUMMARY_INTERVAL_MS ||
      process.env.REPUTATION_RESTRICTION_SUMMARY_INTERVAL_MS ||
      2 * 60 * 60 * 1000
    )
  )

  const ADAPTIVE_FRONT_GATE_DIRECT_ALERTS =
    process.env.ADAPTIVE_FRONT_GATE_DIRECT_ALERTS === "1"

  const PROVIDER_LIMIT_WINDOW = Number(
    process.env.DATACENTER_PROVIDER_WINDOW_MS ||
    24 * 60 * 60 * 1000
  )

  const RPC_ALERT_COOLDOWN = Number(
    process.env.RPC_ALERT_COOLDOWN_MS ||
    10 * 60 * 1000
  )

  const RPC_FAILURE_THRESHOLD = Number(
    process.env.RPC_FAILURE_THRESHOLD || 3
  )

  const TG_TIMEOUT = Number(
    process.env.TG_TIMEOUT_MS || 10000
  )

  const BANGKOK_TIME_ZONE =
    "Asia/Bangkok"

  let telegramQueue =
    Promise.resolve()

  /* =========================
  AUTO REFILL CONFIG
  ========================= */
  const ENABLE_AUTO_REFILL =
    process.env.ENABLE_AUTO_REFILL === "true"

  const ENABLE_REFILL_BUTTON =
    process.env.ENABLE_REFILL_BUTTON === "true"

  const REFILL_READY =
    (
      ENABLE_AUTO_REFILL ||
      ENABLE_REFILL_BUTTON
    ) &&
    !!process.env.REFILL_PRIVATE_KEY

  const REFILL_THRESHOLD = Number(
    process.env.REFILL_THRESHOLD ||
    LOW_BALANCE_THRESHOLD
  )

  const REFILL_AMOUNT =
    process.env.REFILL_AMOUNT || "0.5"

  const REFILL_COOLDOWN = Number(
    process.env.REFILL_COOLDOWN_MS ||
    60 * 60 * 1000
  )

  const REFILL_MAX_PER_DAY = Number(
    process.env.REFILL_MAX_PER_DAY || 3
  )

  const REFILL_MIN_LOW_BALANCE_MS = Number(
    process.env.REFILL_MIN_LOW_BALANCE_MS ||
    10 * 60 * 1000
  )

  const REFILL_ABUSE_WINDOW_MS = Number(
    process.env.REFILL_ABUSE_WINDOW_MS ||
    60 * 60 * 1000
  )

  const REFILL_MAX_RECENT_THREATS = Number(
    process.env.REFILL_MAX_RECENT_THREATS || 30
  )

  const REFILL_MIN_UNIQUE_IP_RATIO = Number(
    process.env.REFILL_MIN_UNIQUE_IP_RATIO || 0
  )

  const REFILL_PAUSE_ALERT_COOLDOWN = Number(
    process.env.REFILL_PAUSE_ALERT_COOLDOWN_MS ||
    30 * 60 * 1000
  )

  const TG_ADMIN_ID = String(
    process.env.TG_ADMIN_ID || ""
  )

  const TG_POLLING_INTERVAL = Number(
    process.env.TG_POLLING_INTERVAL_MS || 3000
  )

  let tgUpdateOffset = 0

  if (
    (
      ENABLE_AUTO_REFILL ||
      ENABLE_REFILL_BUTTON
    ) &&
    !process.env.REFILL_PRIVATE_KEY
  ) {
    console.error(
      "[REFILL DISABLED] REFILL_PRIVATE_KEY missing"
    )
  }

  if (
    ENABLE_REFILL_BUTTON &&
    !TG_ADMIN_ID
  ) {
    console.error(
      "[REFILL BUTTON DISABLED] TG_ADMIN_ID missing"
    )
  }

  /* =========================
  AUTO REFILL TABLE
  ========================= */
  db.exec(`
    CREATE TABLE IF NOT EXISTS auto_refill_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      network TEXT,
      txhash TEXT,
      amount REAL,
      symbol TEXT,
      status TEXT,
      error TEXT,
      created_at INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_auto_refill_network
    ON auto_refill_logs(network);

    CREATE INDEX IF NOT EXISTS idx_auto_refill_created
    ON auto_refill_logs(created_at);

    CREATE INDEX IF NOT EXISTS idx_claim_logs_status_created_address
    ON claim_logs(status, created_at, address);

    CREATE TABLE IF NOT EXISTS provider_notification_locks (
      key TEXT PRIMARY KEY,
      notify_until INTEGER,
      created_at INTEGER,
      updated_at INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_provider_notification_locks_until
    ON provider_notification_locks(notify_until);
  `)

  function migrateMonitorNetworkIds() {
    const migrations = [
      ["0g", "0g-galileo"],
      ["trex", "t-rex"]
    ]

    const tx = db.transaction(() => {
      for (const [from, to] of migrations) {
        db.prepare(`
          UPDATE auto_refill_logs
          SET network = ?
          WHERE network = ?
        `).run(to, from)
      }
    })

    tx()
  }

  migrateMonitorNetworkIds()

  const stmtInsertRefillLog = db.prepare(`
    INSERT INTO auto_refill_logs(
      network,
      txhash,
      amount,
      symbol,
      status,
      error,
      created_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?)
  `)

  const stmtGetProviderNotificationLock = db.prepare(`
    SELECT *
    FROM provider_notification_locks
    WHERE key = ?
  `)

  const stmtDeleteExpiredProviderNotificationLock = db.prepare(`
    DELETE FROM provider_notification_locks
    WHERE key = ?
    AND notify_until <= ?
  `)

  const stmtReserveProviderNotificationLock = db.prepare(`
    INSERT OR IGNORE INTO provider_notification_locks(
      key,
      notify_until,
      created_at,
      updated_at
    )
    VALUES(?, ?, ?, ?)
  `)

  /* =========================
  TELEGRAM
  ========================= */
  function formatNotifyHeader(title) {
    return `${title} | ${formatNotifyDateTime()}`
  }

  function sendTG(
    message,
    extra = {}
  ) {
    telegramQueue =
      telegramQueue
        .catch(() => {})
        .then(() => sendTGNow(message, extra))

    return telegramQueue
  }

  async function sendTGNow(
    message,
    extra = {}
  ) {

    let timer = null

    try {

      if (
        !process.env.TG_TOKEN ||
        !process.env.TG_CHAT_ID
      ) {
        return
      }

      const controller =
        new AbortController()

      timer = setTimeout(
        () => controller.abort(),
        TG_TIMEOUT
      )

      const response = await fetchFn(
        `https://api.telegram.org/bot${process.env.TG_TOKEN}/sendMessage`,
        {
          method: "POST",

          headers: {
            "Content-Type": "application/json"
          },

          body: JSON.stringify({
            chat_id:
              process.env.TG_CHAT_ID,

            text: message,

            disable_web_page_preview: true,

            ...extra
          }),

          signal: controller.signal
        }
      )

      if (!response.ok) {
        const responseBody =
          await response.text().catch(() => "")

        throw new Error(
          `Telegram HTTP ${response.status}${
            responseBody
              ? `: ${responseBody.slice(0, 500)}`
              : ""
          }`
        )
      }

      return true

    } catch (err) {

      console.error(
        "[TG ERROR]",
        err.message
      )

      return false

    } finally {

      if (timer) {
        clearTimeout(timer)
      }
    }
  }

  /* =========================
  HELPERS
  ========================= */
  function safe(
    value,
    fallback = "-"
  ) {

    if (
      value === undefined ||
      value === null ||
      value === ""
    ) {
      return fallback
    }

    return value
  }

  function hasDisplayValue(value) {
    if (
      value === undefined ||
      value === null
    ) {
      return false
    }

    const text =
      String(value).trim().toLowerCase()

    return (
      text !== "" &&
      text !== "undefined" &&
      text !== "null" &&
      text !== "-"
    )
  }

  function formatRows(rows) {
    const cleanRows =
      rows.filter(([, value]) => hasDisplayValue(value))

    return cleanRows
      .map(([label, value]) => `${String(label)}: ${value}`)
      .join("\n")
  }

  function formatDatacenterLimitScope(limitKey = "") {
    const parts =
      String(limitKey || "").split(":")

    if (parts[0] !== "DC") {
      return ""
    }

    return parts.length >= 4
      ? "Network + Country + Provider"
      : "Network + Provider"
  }

  function formatHistoricalScope(type = "") {
    const value =
      String(type || "").toUpperCase()

    if (value === "COUNTRY") {
      return "Network + Country"
    }

    if (value === "PROVIDER") {
      return "Network + Country + Provider"
    }

    return ""
  }

  function formatHistoricalPoints(value) {
    if (!hasDisplayValue(value)) {
      return ""
    }

    const text =
      String(value)

    return text.startsWith("+")
      ? text
      : `+${text}`
  }

  function formatHistoricalMetrics(data = {}, rows = []) {
    return rows.map(([label, key]) => [
      label,
      data[key]
    ])
  }

  function formatReputation(value) {
    if (!hasDisplayValue(value)) {
      return ""
    }

    if (typeof value !== "object") {
      return value
    }

    const scope = [
      value.country,
      value.provider || value.asn || value.key
    ].filter(hasDisplayValue).join("|")

    return [
      value.score,
      value.state,
      scope
    ].filter(hasDisplayValue).join(" / ")
  }

  function formatOptionalNotifyDateTime(value) {
    if (!hasDisplayValue(value)) {
      return ""
    }

    if (typeof value === "number") {
      return formatNotifyDateTime(new Date(value))
    }

    return value
  }

  function formatSections(sections) {
    return sections
      .filter(section => hasDisplayValue(section))
      .join("\n\n")
  }

  function formatStateRows(rows) {
    return rows
      .filter(([, value]) => (
        value !== undefined &&
        value !== null &&
        String(value).trim() !== ""
      ))
      .map(([label, value]) => `${String(label)}:  ${value}`)
      .join("\n")
  }

  function formatRewardType(value = "normal") {
    const text =
      String(value || "normal")
        .replace(/-/g, " ")
        .trim()

    return text
      .split(/\s+/)
      .map(word =>
        word
          ? word.charAt(0).toUpperCase() + word.slice(1)
          : ""
      )
      .join(" ")
  }

  function formatValueWithUnit(value, unit) {
    if (!hasDisplayValue(value)) {
      return ""
    }

    return `${value} ${unit || ""}`.trim()
  }

  function formatExplorerLink(explorer, hash) {
    if (
      !hasDisplayValue(explorer) ||
      !hasDisplayValue(hash)
    ) {
      return ""
    }

    return `${explorer}/tx/${hash}`
  }

  function formatThreatDetail(detail) {
    if (
      detail &&
      typeof detail === "object"
    ) {
      return formatRows([
        ["Requests", detail.requests],
        ["Unique IP", detail.ips],
        ["Wallets", detail.wallets]
      ])
    }

    return safe(detail)
  }

  function networkSymbol(network) {
    return (
      networks[network]?.symbol ||
      "TOKEN"
    )
  }

  function networkReportName(network) {
    return (
      networks[network]?.reportName ||
      networks[network]?.shortName ||
      networks[network]?.name ||
      networks[network]?.slug ||
      network
    )
  }

  function formatNotifyDateTime(date = new Date()) {
    const wibDate = new Date(date.getTime() + 7 * 60 * 60 * 1000)
    const pad = value => String(value).padStart(2, "0")
    const day = pad(wibDate.getUTCDate())
    const month = pad(wibDate.getUTCMonth() + 1)
    const year = String(wibDate.getUTCFullYear()).slice(-2)
    const hours = pad(wibDate.getUTCHours())
    const minutes = pad(wibDate.getUTCMinutes())
    const seconds = pad(wibDate.getUTCSeconds())
    return `${day}/${month}/${year} | ${hours}:${minutes}:${seconds}`
  }

  function getDailyTxNumber() {
    try {
      const row = db.prepare(`
        SELECT COUNT(*) as total
        FROM claim_logs
        WHERE status = 'success'
        AND DATE(
          datetime(
            created_at / 1000,
            'unixepoch',
            '+7 hours'
          )
        ) = DATE(
          'now',
          '+7 hours'
        )
      `).get()

      return Number(row?.total || 0)
    } catch (_) {
      return "-"
    }
  }

  function formatGasFee(data, symbol) {
    const value =
      data.gasFee ??
      data.gas_fee ??
      data.txFee ??
      data.fee ??
      data.transactionFee

    if (value === undefined || value === null || value === "") {
      return "-"
    }

    const text = String(value)

    if (text.includes(" ")) {
      return text
    }

    return `${text} ${symbol}`
  }

  const countryDisplayNames =
    typeof Intl !== "undefined" && Intl.DisplayNames
      ? new Intl.DisplayNames(["en"], { type: "region" })
      : null

  function formatCountryDisplay(value = "") {
    const text = String(value || "").trim()
    const code = text.toUpperCase()

    if (!/^[A-Z]{2}$/.test(code) || !countryDisplayNames) {
      return text
    }

    try {
      return countryDisplayNames.of(code) || text
    } catch (_) {
      return text
    }
  }

  function isNetworkEnabled(network) {
    return (ENABLE[network] ?? 1) === 1
  }

  function providerName(intel) {

    if (!intel) {
      return "Unknown"
    }

  if (intel.datacenterProvider) {
       return intel.datacenterProvider
   }

    const asn =
      String(intel.asn || "").trim()

    const rawOrg =
      String(intel.provider || intel.org || "").trim()

    const org =
      asn
        ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim()
        : rawOrg

    if (org && asn) {
      return `${asn} ${org}`
    }

    if (org) {
      return org
    }

    if (asn) {
      return asn
    }

    return "Unknown"
  }

  /* =========================
  NOISY THREAT SUMMARY
  ========================= */
  const noisyThreatSummary = new Map()

  const noisyThreatConfig = {
    "captcha-failed": {
      title: "CAPTCHA FAIL SUMMARY",
      totalLabel: "Total Attempts",
      interval: CAPTCHA_FAIL_SUMMARY_INTERVAL
    },
    "invalid-session": {
      title: "INVALID SESSION SUMMARY",
      totalLabel: "Total Attempts",
      interval: INVALID_SESSION_SUMMARY_INTERVAL
    },
    "invalid-user-agent": {
      title: "INVALID USER AGENT SUMMARY",
      totalLabel: "Total Attempts",
      interval: INVALID_USER_AGENT_SUMMARY_INTERVAL
    }
  }

  function incrementCounter(map, key) {
    const cleanKey =
      hasDisplayValue(key)
        ? String(key).trim()
        : "Unknown"

    map.set(
      cleanKey,
      (map.get(cleanKey) || 0) + 1
    )
  }

  function topCounterRows(map, limit = 5) {
    return Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([label, count]) => `- ${label}: ${count.toLocaleString("en-US")}`)
      .join("\n")
  }

  function formatIntervalLabel(ms) {
    const minutes =
      Math.max(1, Math.round(ms / 60000))

    if (minutes % 60 === 0) {
      return `${minutes / 60} Hours`
    }

    return `${minutes} Minutes`
  }

  function getNoisyThreatBucket(type, network) {
    const typeKey =
      type || "unknown"

    const key =
      network || "unknown"

    if (!noisyThreatSummary.has(typeKey)) {
      noisyThreatSummary.set(typeKey, new Map())
    }

    const typeBucket =
      noisyThreatSummary.get(typeKey)

    if (!typeBucket.has(key)) {
      typeBucket.set(key, {
        total: 0,
        ips: new Set(),
        countries: new Map(),
        providers: new Map()
      })
    }

    return typeBucket.get(key)
  }

  function recordNoisyThreatSummary(data = {}) {
    const type =
      data.type || "unknown"

    const network =
      data.network || "unknown"

    const bucket =
      getNoisyThreatBucket(type, network)

    bucket.total += 1

    if (hasDisplayValue(data.ip)) {
      bucket.ips.add(String(data.ip))
    }

    incrementCounter(
      bucket.countries,
      formatCountryDisplay(data.country || data.intel?.country)
    )

    incrementCounter(
      bucket.providers,
      data.provider || providerName(data.intel)
    )
  }

  function sendNoisyThreatSummary(type) {
    const config =
      noisyThreatConfig[type]

    const typeBucket =
      noisyThreatSummary.get(type)

    if (!config || !typeBucket) {
      return
    }

    for (const [network, bucket] of typeBucket.entries()) {
      if (!bucket.total) {
        continue
      }

      const countryRows =
        topCounterRows(bucket.countries) ||
        "- Unknown: 0"

      const providerRows =
        topCounterRows(bucket.providers) ||
        "- Unknown: 0"

      sendTG(
`${formatNotifyHeader(`\u26A0\uFE0F ${config.title} (${formatIntervalLabel(config.interval)})`)}

Network: ${safe(networkReportName(network))}

${config.totalLabel}: ${bucket.total.toLocaleString("en-US")}
Total Unique IPs: ${bucket.ips.size.toLocaleString("en-US")}

Top Countries:
${countryRows}

Top Providers:
${providerRows}`.trimEnd()
      )
    }

    noisyThreatSummary.delete(type)
  }

  const captchaFailSummaryTimer =
    setInterval(
      () => sendNoisyThreatSummary("captcha-failed"),
      CAPTCHA_FAIL_SUMMARY_INTERVAL
    )

  if (captchaFailSummaryTimer.unref) {
    captchaFailSummaryTimer.unref()
  }

  const invalidSessionSummaryTimer =
    setInterval(
      () => sendNoisyThreatSummary("invalid-session"),
      INVALID_SESSION_SUMMARY_INTERVAL
    )

  if (invalidSessionSummaryTimer.unref) {
    invalidSessionSummaryTimer.unref()
  }

  const invalidUserAgentSummaryTimer =
    setInterval(
      () => sendNoisyThreatSummary("invalid-user-agent"),
      INVALID_USER_AGENT_SUMMARY_INTERVAL
    )

  if (invalidUserAgentSummaryTimer.unref) {
    invalidUserAgentSummaryTimer.unref()
  }

  /* =========================
  ADAPTIVE FRONT GATE SUMMARY
  ========================= */
  const adaptiveFrontGateSummary =
    adaptiveFrontGateSummaryState.buckets

  function getAdaptiveFrontGateSummaryBucket(network) {
    const key =
      hasDisplayValue(network)
        ? String(network).trim()
        : "unknown"

    if (!adaptiveFrontGateSummary.has(key)) {
      adaptiveFrontGateSummary.set(key, {
        totalEscalations: 0,
        totalCaptchaFail: 0,
        ips: new Set(),
        countries: new Map(),
        providers: new Map(),
        asns: new Map(),
        scopes: new Map()
      })
    }

    return adaptiveFrontGateSummary.get(key)
  }

  function recordAdaptiveFrontGateSummary(data = {}) {
    const bucket =
      getAdaptiveFrontGateSummaryBucket(data.network)

    bucket.totalEscalations += 1
    bucket.totalCaptchaFail +=
      Number(data.captchaFailCount || 0)

    if (hasDisplayValue(data.ip)) {
      bucket.ips.add(String(data.ip).trim())
    }

    incrementCounter(
      bucket.countries,
      formatCountryDisplay(data.country)
    )

    incrementCounter(
      bucket.providers,
      data.provider
    )

    incrementCounter(
      bucket.asns,
      data.asn
    )

    const activatedScopes =
      Array.isArray(data.activatedScopes)
        ? data.activatedScopes
        : []

    if (activatedScopes.length) {
      for (const scope of activatedScopes) {
        incrementCounter(
          bucket.scopes,
          scope.scopeKey || scope.scope || scope.source
        )
      }
    } else {
      incrementCounter(
        bucket.scopes,
        data.scopeKey || data.scope || data.source || "ip"
      )
    }
  }

  function sendAdaptiveFrontGateSummary() {
    if (!adaptiveFrontGateSummary.size) {
      return
    }

    for (const [network, bucket] of adaptiveFrontGateSummary.entries()) {
      if (!bucket.totalEscalations) {
        continue
      }

      const countryRows =
        topCounterRows(bucket.countries) ||
        "- Unknown: 0"

      const providerRows =
        topCounterRows(bucket.providers) ||
        "- Unknown: 0"

      const asnRows =
        topCounterRows(bucket.asns) ||
        "- Unknown: 0"

      const scopeRows =
        topCounterRows(bucket.scopes) ||
        "- Unknown: 0"

      sendTG(
`${formatNotifyHeader(`\u26A0\uFE0F ADAPTIVE FRONT GATE HCAPTCHA SUMMARY | ${formatIntervalLabel(ADAPTIVE_FRONT_GATE_SUMMARY_INTERVAL)}`)}

Network: ${safe(networkReportName(network))}

Gate hCaptcha Escalations: ${bucket.totalEscalations.toLocaleString("en-US")}
Unique IPs: ${bucket.ips.size.toLocaleString("en-US")}
CAPTCHA Fail Signals: ${bucket.totalCaptchaFail.toLocaleString("en-US")}

Top Escalation Scopes:
${scopeRows}

Top Countries:
${countryRows}

Top Providers:
${providerRows}

Top ASNs:
${asnRows}`.trimEnd()
      )
    }

    adaptiveFrontGateSummary.clear()
  }

  function notifyAdaptiveFrontGateRestriction(data = {}) {
    sendTG(
`${formatNotifyHeader("\u26A0\uFE0F ADAPTIVE FRONT GATE HCAPTCHA ESCALATION")}

${formatRows([
  ["Action", data.action],
  ["Reason", data.reason],
  ["Reason Code", data.reasonCode],
  ["IP", data.ip],
  ["Country", formatCountryDisplay(data.country)],
  ["Provider", data.provider],
  ["ASN", data.asn],
  ["Network", safe(networkReportName(data.network))],
  ["Scope", data.scopeKey || data.scope || data.source],
  ["CAPTCHA Fail Count", data.captchaFailCount],
  ["Verification Count", data.verificationCount || data.restrictionCount],
  ["Threshold", data.threshold],
  ["Window", formatDuration(data.windowMs)],
  ["Duration", formatDuration(data.restrictMs)],
  ["hCaptcha Until", formatOptionalNotifyDateTime(data.hcaptchaUntil || data.restrictedUntil)]
])}`.trimEnd()
    )
  }

  adaptiveFrontGateSummaryState.flush =
    sendAdaptiveFrontGateSummary

  if (!adaptiveFrontGateSummaryState.timer) {
    adaptiveFrontGateSummaryState.timer =
      setInterval(
        () => {
          if (adaptiveFrontGateSummaryState.flush) {
            adaptiveFrontGateSummaryState.flush()
          }
        },
        ADAPTIVE_FRONT_GATE_SUMMARY_INTERVAL
      )

    if (adaptiveFrontGateSummaryState.timer.unref) {
      adaptiveFrontGateSummaryState.timer.unref()
    }
  }

  function escapeRegExp(value = "") {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  }

  function isCooldownActive(
    cache,
    key,
    ttl
  ) {

    const current = Date.now()
    const last = cache[key]

    if (
      last &&
      current - last < ttl
    ) {
      return true
    }

    cache[key] = current

    return false
  }

  function normalizeProviderAlertKey(key) {
    return String(key || "")
      .trim()
      .toLowerCase()
  }

  function providerLockLog(event, data = {}) {
    const parts = [
      `pid=${process.pid}`,
      `db=${db.name || "unknown"}`,
      `key=${data.key || ""}`
    ]

    if (data.notifyUntil) {
      parts.push(`notify_until=${data.notifyUntil}`)
      parts.push(`notify_until_iso=${new Date(data.notifyUntil).toISOString()}`)
    }

    if (data.reason) {
      parts.push(`reason=${data.reason}`)
    }

    if (data.error) {
      parts.push(`error=${data.error}`)
    }

    console.log(
      `[PROVIDER LOCK ${event}]`,
      parts.join(" ")
    )
  }

  function providerAlertKey(data) {

    if (data.limitKey) {
      return normalizeProviderAlertKey(data.limitKey)
    }

    return normalizeProviderAlertKey([
      data.network || "unknown",
      data.provider || data.detail || "unknown"
    ].join(":"))
  }

  function datacenterThreatProviderKey(data = {}) {
    const provider =
      data.provider ||
      data.providerOrg ||
      data.asn ||
      data.detail ||
      "unknown"

    return normalizeProviderAlertKey(
      `threat:datacenter-ip:${provider}`
    )
  }

  function markProviderBlocked(key) {
    const normalizedKey =
      normalizeProviderAlertKey(key)

    if (!normalizedKey) {
      return
    }

    const current = Date.now()
    const until = current + PROVIDER_LIMIT_WINDOW

    blockedProviderAlerts[normalizedKey] = until

    try {
      const result =
        stmtReserveProviderNotificationLock.run(
          normalizedKey,
          until,
          current,
          current
        )

      providerLockLog(
        result.changes === 1 ? "CREATED" : "HIT",
        {
          key: normalizedKey,
          notifyUntil: until,
          reason: "mark-provider-blocked"
        }
      )
    } catch (err) {
      providerLockLog(
        "ERROR",
        {
          key: normalizedKey,
          notifyUntil: until,
          error: err.message
        }
      )

      console.error(
        "[PROVIDER NOTIFICATION LOCK ERROR]",
        err.message
      )
    }
  }

  function isProviderBlocked(key) {
    const normalizedKey =
      normalizeProviderAlertKey(key)

    if (!normalizedKey) {
      return false
    }

    const current = Date.now()
    const until = blockedProviderAlerts[normalizedKey]

    if (!until) {
      try {
        const row =
          stmtGetProviderNotificationLock.get(
            normalizedKey
          )

        if (!row) {
          providerLockLog(
            "MISS",
            {
              key: normalizedKey
            }
          )

          return false
        }

        const notifyUntil =
          Number(row.notify_until || 0)

        if (current >= notifyUntil) {
          const result =
            stmtDeleteExpiredProviderNotificationLock.run(
              normalizedKey,
              current
            )

          providerLockLog(
            "EXPIRED",
            {
              key: normalizedKey,
              notifyUntil,
              reason: `deleted=${result.changes}`
            }
          )

          return false
        }

        blockedProviderAlerts[normalizedKey] =
          notifyUntil

        providerLockLog(
          "HIT",
          {
            key: normalizedKey,
            notifyUntil,
            reason: "sqlite"
          }
        )

        return true
      } catch (err) {
        providerLockLog(
          "ERROR",
          {
            key: normalizedKey,
            error: err.message
          }
        )

        console.error(
          "[PROVIDER NOTIFICATION LOCK ERROR]",
          err.message
        )
        return false
      }
    }

    if (current >= until) {
      delete blockedProviderAlerts[normalizedKey]

      try {
        const result =
          stmtDeleteExpiredProviderNotificationLock.run(
            normalizedKey,
            current
          )

        providerLockLog(
          "EXPIRED",
          {
            key: normalizedKey,
            notifyUntil: until,
            reason: `memory deleted=${result.changes}`
          }
        )
      } catch (err) {
        providerLockLog(
          "ERROR",
          {
            key: normalizedKey,
            notifyUntil: until,
            error: err.message
          }
        )

        console.error(
          "[PROVIDER NOTIFICATION LOCK ERROR]",
          err.message
        )
      }

      return false
    }

    providerLockLog(
      "HIT",
      {
        key: normalizedKey,
        notifyUntil: until,
        reason: "memory"
      }
    )

    return true
  }

  function reserveProviderLimitNotification(key) {
    const normalizedKey =
      normalizeProviderAlertKey(key)

    if (!normalizedKey) {
      return false
    }

    const current = Date.now()
    const until = current + PROVIDER_LIMIT_WINDOW

    try {
      const deleted =
        stmtDeleteExpiredProviderNotificationLock.run(
          normalizedKey,
          current
        )

      if (deleted.changes > 0) {
        providerLockLog(
          "EXPIRED",
          {
            key: normalizedKey,
            reason: `reserve cleanup deleted=${deleted.changes}`
          }
        )
      }

      const result =
        stmtReserveProviderNotificationLock.run(
          normalizedKey,
          until,
          current,
          current
        )

      if (result.changes !== 1) {
        const row =
          stmtGetProviderNotificationLock.get(
            normalizedKey
          )

        if (
          row &&
          current < Number(row.notify_until || 0)
        ) {
          const notifyUntil =
            Number(row.notify_until || 0)

          blockedProviderAlerts[normalizedKey] =
            notifyUntil

          providerLockLog(
            "HIT",
            {
              key: normalizedKey,
              notifyUntil,
              reason: "reserve"
            }
          )
        } else {
          providerLockLog(
            "HIT",
            {
              key: normalizedKey,
              reason: "reserve no-active-row"
            }
          )
        }

        return false
      }

      blockedProviderAlerts[normalizedKey] = until

      providerLockLog(
        "CREATED",
        {
          key: normalizedKey,
          notifyUntil: until
        }
      )

      return true
    } catch (err) {
      providerLockLog(
        "ERROR",
        {
          key: normalizedKey,
          notifyUntil: until,
          error: err.message
        }
      )

      console.error(
        "[PROVIDER NOTIFICATION LOCK ERROR]",
        err.message
      )

      if (isProviderBlocked(normalizedKey)) {
        return false
      }

      markProviderBlocked(normalizedKey)
      return true
    }
  }

  function reserveNotificationOnce(key) {
    const normalizedKey =
      normalizeProviderAlertKey(key)

    if (!normalizedKey) {
      return false
    }

    const current = Date.now()

    try {
      const result =
        stmtReserveProviderNotificationLock.run(
          normalizedKey,
          0,
          current,
          current
        )

      return result.changes === 1
    } catch (err) {
      console.error(
        "[NOTIFICATION ONCE LOCK ERROR]",
        err.message
      )

      return false
    }
  }

  function formatDuration(ms) {
    const value = Number(ms || 0)

    const minute = 60 * 1000
    const hour = 60 * minute
    const day = 24 * hour

    if (value >= day && value % day === 0) {
      const days = value / day
      return `${days} ${days === 1 ? "Day" : "Days"}`
    }

    if (value >= hour && value % hour === 0) {
      const hours = value / hour
      return `${hours} ${hours === 1 ? "Hour" : "Hours"}`
    }

    if (value >= minute && value % minute === 0) {
      const minutes = value / minute
      return `${minutes} ${minutes === 1 ? "Minute" : "Minutes"}`
    }

    return `${Math.max(Math.round(value / 1000), 1)} Seconds`
  }

  /* =========================
  TELEGRAM CALLBACK
  ========================= */
  async function answerCallbackQuery(
    callbackQueryId,
    text
  ) {

    let timer = null

    try {

      if (
        !process.env.TG_TOKEN ||
        !callbackQueryId
      ) {
        return
      }

      const controller =
        new AbortController()

      timer = setTimeout(
        () => controller.abort(),
        TG_TIMEOUT
      )

      await fetchFn(
        `https://api.telegram.org/bot${process.env.TG_TOKEN}/answerCallbackQuery`,
        {
          method: "POST",

          headers: {
            "Content-Type": "application/json"
          },

          body: JSON.stringify({
            callback_query_id:
              callbackQueryId,

            text,

            show_alert: false
          }),

          signal: controller.signal
        }
      )

    } catch (err) {

      console.error(
        "[TG CALLBACK ERROR]",
        err.message
      )

    } finally {

      if (timer) {
        clearTimeout(timer)
      }
    }
  }

  async function fetchTelegramUpdates() {

    let timer = null

    try {

      if (
        !ENABLE_REFILL_BUTTON ||
        !process.env.TG_TOKEN
      ) {
        return []
      }

      const controller =
        new AbortController()

      timer = setTimeout(
        () => controller.abort(),
        TG_TIMEOUT
      )

      const params =
        new URLSearchParams()

      params.set("timeout", "0")

      params.set(
        "allowed_updates",
        JSON.stringify([
          "callback_query"
        ])
      )

      if (tgUpdateOffset) {
        params.set(
          "offset",
          String(tgUpdateOffset)
        )
      }

      const response =
        await fetchFn(
          `https://api.telegram.org/bot${process.env.TG_TOKEN}/getUpdates?${params.toString()}`,
          {
            signal:
              controller.signal
          }
        )

      const data =
        await response.json()

      if (!data.ok) {

        console.error(
          "[TG POLL ERROR]",
          data.description ||
          "Unknown"
        )

        return []
      }

      return data.result || []

    } catch (err) {

      console.error(
        "[TG POLL ERROR]",
        err.message
      )

      return []

    } finally {

      if (timer) {
        clearTimeout(timer)
      }
    }
  }

  /* =========================
  AUTO REFILL LIMIT
  ========================= */
  function countAutoRefillToday(network) {

    const row = db.prepare(`
      SELECT COUNT(*) as total
      FROM auto_refill_logs
      WHERE network = ?
      AND status = 'success'
      AND DATE(
        datetime(
          created_at / 1000,
          'unixepoch',
          'localtime'
        )
      ) = DATE(
        'now',
        'localtime'
      )
    `).get(network)

    return Number(
      row?.total || 0
    )
  }

  function canAutoRefill(network) {
    return (
      countAutoRefillToday(network) <
      REFILL_MAX_PER_DAY
    )
  }

  function logAutoRefill(
    network,
    txhash,
    amount,
    symbol,
    status,
    error = ""
  ) {

    try {

      stmtInsertRefillLog.run(
        network,
        txhash || "",
        Number(amount || 0),
        symbol ||
        networkSymbol(network),
        status,
        String(error || "")
          .slice(0, 500),
        Date.now()
      )

    } catch (err) {

      console.error(
        "[AUTO REFILL LOG ERROR]",
        err
      )
    }
  }

  function markLowBalance(
    network,
    balance
  ) {

    if (
      Number(balance) <=
      REFILL_THRESHOLD
    ) {

      if (
        !refillLowSince[network]
      ) {
        refillLowSince[network] =
          Date.now()
      }

      return
    }

    delete refillLowSince[network]
  }

  function hasStableLowBalance(
    network
  ) {

    const since =
      refillLowSince[network]

    if (!since) {
      return false
    }

    return (
      Date.now() - since >=
      REFILL_MIN_LOW_BALANCE_MS
    )
  }

  function getRecentTrafficStats(
    network
  ) {

    const since =
      Date.now() -
      REFILL_ABUSE_WINDOW_MS

    const claims = db.prepare(`
      SELECT
        COUNT(*) as total,
        COUNT(DISTINCT ip) as uniqueIp
      FROM claim_logs
      WHERE network = ?
      AND status = 'success'
      AND created_at >= ?
    `).get(network, since)

    const threats = db.prepare(`
      SELECT
        COUNT(*) as total,
        COUNT(DISTINCT ip) as uniqueIp
      FROM threat_logs
      WHERE network = ?
      AND created_at >= ?
    `).get(network, since)

    return {
      claims:
        Number(claims?.total || 0),

      claimIPs:
        Number(claims?.uniqueIp || 0),

      threats:
        Number(threats?.total || 0),

      threatIPs:
        Number(threats?.uniqueIp || 0)
    }
  }

  async function shouldPauseRefillForAbuse(
    network
  ) {

    const stats =
      getRecentTrafficStats(
        network
      )

    const ratio =
      stats.claims > 0
        ? (
            stats.claimIPs /
            stats.claims
          )
        : 1

    const tooManyThreats =
      REFILL_MAX_RECENT_THREATS > 0 &&
      stats.threats >=
      REFILL_MAX_RECENT_THREATS

    const poorIpDiversity =
      REFILL_MIN_UNIQUE_IP_RATIO > 0 &&
      stats.claims >= 5 &&
      ratio <
      REFILL_MIN_UNIQUE_IP_RATIO

    if (
      !tooManyThreats &&
      !poorIpDiversity
    ) {
      return false
    }

    const reason =
      tooManyThreats
        ? `recent threats ${stats.threats}/${REFILL_MAX_RECENT_THREATS}`
        : `unique IP ratio ${ratio.toFixed(2)}`

    if (
      !isCooldownActive(
        lastRefillPauseAlert,
        network,
        REFILL_PAUSE_ALERT_COOLDOWN
      )
    ) {

      await sendTG(
`${formatNotifyHeader("\u23F8\uFE0F AUTO REFILL PAUSED")}

Network: ${networkReportName(network)}
Reason: ${reason}

Recent Claims: ${stats.claims}
Recent Claim IP: ${stats.claimIPs}

Recent Threats: ${stats.threats}
Recent Threat IP: ${stats.threatIPs}`
      )
    }

    return true
  }

  /* =========================
  TX SUCCESS
  ========================= */
  function notifyTx(data) {
    const historicalReputation =
      data.historicalReputation || {}

    const summaryRows =
      formatRows([
        ["Network", safe(networkReportName(data.network))],
        ["Amount", formatValueWithUnit(data.amount, data.symbol)],
        ["Gas fee", formatGasFee(data, data.symbol)],
        ["Reward", formatRewardType(data.rewardType || "normal")],
        ["Campaign ID", data.campaignId],
        ["Time", `${data.responseTime}ms`],
        ["Balance", formatValueWithUnit(data.balance, data.symbol)]
      ])

    const sourceRows =
      formatRows([
        ["Wallet", safe(data.address)],
        ["IP", safe(data.ip)],
        ["Country", safe(formatCountryDisplay(data.country || data.intel?.country))],
        ["City", safe(data.city || data.intel?.city)],
        ["Provider", providerName(data.intel)],
        ...formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints }),
        ["RPC", safe(data.rpc)]
      ])

    const explorerRows =
      formatRows([
        ["Explorer", formatExplorerLink(data.explorer, data.hash)]
      ])

    const riskRows =
      formatRows([
        ["Risk", data.risk],
        ["Realtime Score", data.realtimeScore],
        ["Historical Score", data.historicalScore ?? historicalReputation.score],
        ["Decision Source", data.decisionSource ?? historicalReputation.decisionSource],
        ["ASN Reputation", formatReputation(data.asnReputation ?? historicalReputation.asnReputation)],
        ["Provider Reputation", formatReputation(data.providerReputation ?? historicalReputation.providerReputation ?? historicalReputation)],
        ["ASN State", data.asnState],
        ["Provider State", data.providerState],
        ["Historical State", data.historicalState ?? historicalReputation.state]
      ])

    sendTG(
`${formatNotifyHeader(`\u2705 #${data.successNumber || getDailyTxNumber()} | SUCCESS`)}

${formatSections([
  summaryRows,
  sourceRows,
  riskRows,
  explorerRows
])}`
    )
  }

  /* =========================
  LOW BALANCE
  ========================= */
  function notifyLowBalance(
    network,
    balance,
    symbol = networkSymbol(network)
  ) {

    if (!isNetworkEnabled(network)) {
      return
    }

    if (
      isCooldownActive(
        lastLowBalanceAlert,
        network,
        LOW_BALANCE_REMINDER_INTERVAL
      )
    ) {
      return
    }

    const replyMarkup =
      ENABLE_REFILL_BUTTON &&
      REFILL_READY &&
      TG_ADMIN_ID
        ? {
            inline_keyboard: [
              [
                {
                  text:
                    `Refill ${networkReportName(network)}`,

                  callback_data:
                    `refill:${network}`
                }
              ]
            ]
          }
        : undefined

    sendTG(
`${formatNotifyHeader("\uD83D\uDCB0 LOW BALANCE")}

Network: ${networkReportName(network)}
Balance: ${Number(balance).toFixed(6)} ${symbol}

Suggested Refill:
${REFILL_AMOUNT} ${symbol}`,
      replyMarkup
        ? {
            reply_markup:
              replyMarkup
          }
        : {}
    )
  }

  /* =========================
  RPC ERROR
  ========================= */
  function formatRpcAlert(err) {
    const message = String(err?.message || "").toLowerCase()
    const nestedMessage = String(err?.error?.message || "").toLowerCase()
    const status = String(
      err?.info?.responseStatus ||
      err?.response?.status ||
      err?.status ||
      ""
    ).toLowerCase()
    const responseBody = String(err?.info?.responseBody || "").toLowerCase()
    const providerCode = String(
      err?.error?.code ||
      err?.code ||
      ""
    ).toLowerCase()
    const detail = `${message} ${nestedMessage} ${status} ${responseBody} ${providerCode}`

    if (
      detail.includes("free plan") ||
      detail.includes("upgrade to paid") ||
      detail.includes("rate limit") ||
      detail.includes("too many requests") ||
      detail.includes(" 429") ||
      detail.includes("code: 30")
    ) {
      return {
        reason: "RPC usage limit reached",
        impact: "Requests to the provider are being limited or queued.",
        action: "Wait for the quota to reset or switch to a backup RPC endpoint."
      }
    }

    if (
      detail.includes("unknown host") ||
      detail.includes("not found") ||
      detail.includes(" 404")
    ) {
      return {
        reason: "RPC endpoint not found",
        impact: "The RPC URL may be incorrect, changed, or no longer available.",
        action: "Check the network RPC URL and replace the endpoint if needed."
      }
    }

    if (
      detail.includes("unauthorized") ||
      detail.includes("forbidden") ||
      detail.includes(" 401") ||
      detail.includes(" 403") ||
      detail.includes("invalid api key")
    ) {
      return {
        reason: "RPC access denied",
        impact: "The provider credentials or permissions are not valid.",
        action: "Check the API key, service plan, and endpoint permissions."
      }
    }

    if (
      detail.includes("gateway") ||
      detail.includes(" 502") ||
      detail.includes(" 503") ||
      detail.includes(" 504") ||
      detail.includes("service unavailable")
    ) {
      return {
        reason: "RPC provider is unavailable",
        impact: "The provider is experiencing a temporary service issue.",
        action: "Try again shortly or switch to a backup endpoint."
      }
    }

    if (
      detail.includes("timeout") ||
      detail.includes("etimedout") ||
      detail.includes("econn") ||
      detail.includes("socket") ||
      detail.includes("network") ||
      detail.includes("missing response")
    ) {
      return {
        reason: "RPC connection timed out or was interrupted",
        impact: "The blockchain check could not be completed.",
        action: "Check the provider connection or use a backup endpoint."
      }
    }

    return {
      reason: "RPC request failed",
      impact: "The blockchain check for this network could not be completed.",
      action: "Check the RPC endpoint and server logs for technical details."
    }
  }

  function rpcEndpointForAlert(network, err) {
    const endpoint =
      err?.info?.requestUrl ||
      err?.requestUrl ||
      networks[network]?.rpc ||
      "Unavailable"

    return String(endpoint)
  }

  function notifyError(
    network,
    err
  ) {

    try {

      const msg =
        err?.message ||
        "Unknown"

      const lowered =
        msg.toLowerCase()

      const isRpcError = [
        "timeout",
        "network",
        "socket",
        "gateway",
        "503",
        "429",
        "missing response",
        "econn",
        "etimedout",
        "network changed"
      ].some(item =>
        lowered.includes(item)
      )

      if (!isRpcError) {
        return
      }

      if (
        isCooldownActive(
          lastRpcAlert,
          network,
          RPC_ALERT_COOLDOWN
        )
      ) {
        return
      }

      console.error(
        `[RPC ERROR] ${networkReportName(network)}`,
        msg
      )

      const alert = formatRpcAlert(err)
      const endpoint = rpcEndpointForAlert(network, err)

      sendTG(
`${formatNotifyHeader("\u274C RPC ERROR")}

Network: ${networkReportName(network)}
RPC: ${endpoint}
Issue: ${alert.reason}
Impact: ${alert.impact}
Action: ${alert.action}`
      )

    } catch (e) {

      console.error(
        "[MONITOR ERROR]",
        e
      )
    }
  }

  /* =========================
  ABUSE
  ========================= */
  function notifyAbuse(
    ip,
    type,
    count
  ) {

    const key =
      `${ip}:${type}`

    if (
      isCooldownActive(
        lastAbuseAlert,
        key,
        ABUSE_COOLDOWN
      )
    ) {
      return
    }

    sendTG(
`${formatNotifyHeader("\uD83D\uDEA8 ABUSE DETECTED")}

IP: ${ip}
Type: ${type}
Count: ${count}`
    )
  }

  /* =========================
  THREAT
  ========================= */
  function notifyThreat(data) {

    try {
      const historicalReputation =
        data.historicalReputation || {}

      if (noisyThreatConfig[data.type]) {
        recordNoisyThreatSummary(data)
        return
      }

      if (data.type === "attack-cluster") {

    const clusterKey =
      `${safe(networkReportName(data.network), "unknown")}:attack-cluster`

    if (
      isCooldownActive(
        lastThreatAlert,
        clusterKey,
        THREAT_COOLDOWN
      )
    ) {
      return
    }

    const threatRows =
      formatRows([
        ["Network", safe(networkReportName(data.network))],
        ["Type", safe(data.type)],
        ["Detail", "Attack cluster detected"]
      ])

    const sourceRows =
      formatRows([
        ["IP", safe(data.ip)]
      ])

    const clusterRows =
      formatThreatDetail(data.detail)

    const riskRows =
      formatRows([
        ["Realtime Score", data.realtimeScore],
        ["Historical Score", data.historicalScore ?? historicalReputation.score],
        ["Decision Source", data.decisionSource ?? historicalReputation.decisionSource],
        ["ASN Reputation", formatReputation(data.asnReputation ?? historicalReputation.asnReputation)],
        ["Provider Reputation", formatReputation(data.providerReputation ?? historicalReputation.providerReputation ?? historicalReputation)],
        ["ASN State", data.asnState],
        ["Provider State", data.providerState],
        ["FindIP Proxy", data.proxyType],
        ["Proxy Mini Claims", data.miniClaims],
        ["Proxy Mini Limit", data.miniRewardLimit],
        ["Cooldown Until", formatOptionalNotifyDateTime(data.cooldownUntil ?? historicalReputation.cooldownUntil ?? historicalReputation.expireAt ?? historicalReputation.expire_at)]
      ])

    return sendTG(
`${formatNotifyHeader("\u26A0\uFE0F THREAT DETECTED")}

${threatRows}

${sourceRows}

${formatSections([
  clusterRows,
  riskRows
])}

Status: Shield mode activated`.trimEnd()
    )
  }

      if (data.type === "datacenter-faucet-disabled") {
        const key =
          "GLOBAL:DATACENTER_FAUCET_DISABLED"

        if (!reserveNotificationOnce(key)) {
          return
        }

        const title =
          "\u26D4 DATACENTER FAUCET DISABLED"

        const policyRows =
          formatRows([
            ["Network", "All Networks"],
            ["Policy", data.type],
            ["Status", "Datacenter faucet globally disabled"]
          ])

        return sendTG(
`${formatNotifyHeader(title)}

${policyRows}`.trimEnd()
        )
      }

      const key =
        data.limitKey
          ? String(data.limitKey)
          : `${networkReportName(data.network)}:${data.ip}:${data.type}`

      if (
        data.type === "datacenter-ip" &&
        !data.forceNotify &&
        !reserveProviderLimitNotification(
          datacenterThreatProviderKey(data)
        )
      ) {
        return
      }

      if (data.limitKey && isProviderBlocked(key)) {
        return
      }

      if (
        isCooldownActive(
          lastThreatAlert,
          key,
          THREAT_COOLDOWN
        )
      ) {
        return
      }

      const title =
        data.type === "findip-verification-unavailable"
          ? "ℹ️ FINDIP VERIFICATION UNAVAILABLE"
          : "⚠️ THREAT DETECTED"

      const threatRows =
        formatRows([
          ["Network", safe(networkReportName(data.network))],
          ["Type", safe(data.type)],
          ["Detail", safe(data.detail)]
        ])

      const sourceRows =
        formatRows([
          ["IP", safe(data.ip)],
          ["ASN", data.asn],
          ["Provider", data.provider],
          ["Country", formatCountryDisplay(data.country)],
          ["City", data.city],
          ["Intel Source", data.intelSource],
          ["Limit Key", data.limitKey]
        ])

      const riskRows =
        formatRows([
          ["Realtime Score", data.realtimeScore],
          ["Historical Score", data.historicalScore ?? historicalReputation.score],
          ["Decision Source", data.decisionSource ?? historicalReputation.decisionSource],
          ["ASN Reputation", formatReputation(data.asnReputation ?? historicalReputation.asnReputation)],
          ["Provider Reputation", formatReputation(data.providerReputation ?? historicalReputation.providerReputation ?? historicalReputation)],
          ["ASN State", data.asnState],
          ["Provider State", data.providerState],
          ["FindIP Proxy", data.proxyType],
          ["FindIP Status", data.findipStatus],
        ["Proxy Mini Claims", data.miniClaims],
        ["Proxy Mini Limit", data.miniRewardLimit],
        ["Cooldown Until", formatOptionalNotifyDateTime(data.cooldownUntil ?? historicalReputation.cooldownUntil ?? historicalReputation.expireAt ?? historicalReputation.expire_at)]
        ])

      sendTG(
`${formatNotifyHeader(title)}

${threatRows}

${formatSections([
  sourceRows,
  riskRows
])}`.trimEnd()
        )

      } catch (err) {

        console.error(
          "[THREAT ERROR]",
          err
        )
      }
    }

    /* =========================
    ADAPTIVE FRONT GATE
    ========================= */
    function notifyAdaptiveFrontGate(data = {}) {
      recordAdaptiveFrontGateSummary(data)

      if (
        ADAPTIVE_FRONT_GATE_DIRECT_ALERTS &&
        hasDisplayValue(data.hcaptchaUntil || data.restrictedUntil)
      ) {
        notifyAdaptiveFrontGateRestriction(data)
      }
    }

    /* =========================
    HISTORICAL REPUTATION
    ========================= */
    function notifyHistoricalReputation(data = {}) {
      const event =
        String(data.event || "").toUpperCase()

      if (event === "PROVIDER_ESCALATION") {
        return sendTG(
`${formatNotifyHeader("\uD83D\uDEA8 HISTORICAL PROVIDER ESCALATION")}

${formatRows([
  ["Country", formatCountryDisplay(data.country)],
  ["Provider", safe(data.provider)],
  ["Network", safe(networkReportName(data.network))],
  ["Signal", data.signal],
  ["Points", formatHistoricalPoints(data.points)],
  ...formatHistoricalMetrics(data, [
    ["Claims", "claims"],
    ["Unique IPs", "uniqueIPs"],
    ["Unique Wallets", "uniqueWallets"],
    ["Unique ASNs", "uniqueASNs"],
    ["Unique Cities", "uniqueCities"],
    ["Unique Networks", "uniqueNetworks"],
    ["Velocity", "velocity"]
  ]),
  ["Status", "PROVIDER REPUTATION ESCALATED"]
])}`.trimEnd()
        )
      }

      if (event === "COUNTRY_ESCALATION") {
        return sendTG(
`${formatNotifyHeader("\uD83D\uDEA8 HISTORICAL COUNTRY ESCALATION")}

${formatRows([
  ["Country", formatCountryDisplay(data.country)],
  ["Network", safe(networkReportName(data.network))],
  ["Signal", data.signal],
  ["Points", formatHistoricalPoints(data.points)],
  ...formatHistoricalMetrics(data, [
    ["Claims", "claims"],
    ["Unique IPs", "uniqueIPs"],
    ["Unique Wallets", "uniqueWallets"],
    ["Unique Providers", "uniqueProviders"],
    ["Unique ASNs", "uniqueASNs"],
    ["Unique Networks", "uniqueNetworks"],
    ["Unique Cities", "uniqueCities"]
  ]),
  ["Status", "COUNTRY REPUTATION ESCALATED"]
])}

Distributed activity detected across multiple providers/ASNs.`.trimEnd()
        )
      }

      if (event === "COUNTRY_COOLDOWN") {
        return sendTG(
`${formatNotifyHeader("\uD83D\uDED1 COUNTRY COOLDOWN")}

${formatRows([
  ["Country", formatCountryDisplay(data.country)],
  ["Network", safe(networkReportName(data.network))],
  ["Scope", formatHistoricalScope("COUNTRY")],
  ["Country Score", data.countryScore],
  ["Duration", formatDuration(data.cooldownMs)],
  ["Next Claim", formatOptionalNotifyDateTime(data.nextClaimAt)],
  ["Reason", "Historical country reputation reached block threshold."]
])}`.trimEnd()
        )
      }

      if (event === "PROVIDER_COOLDOWN") {
        return sendTG(
`${formatNotifyHeader("\uD83D\uDED1 PROVIDER COOLDOWN")}

${formatRows([
  ["Country", formatCountryDisplay(data.country)],
  ["Provider", safe(data.provider)],
  ["Network", safe(networkReportName(data.network))],
  ["Scope", formatHistoricalScope("PROVIDER")],
  ["Provider Score", data.providerScore],
  ["Duration", formatDuration(data.cooldownMs)],
  ["Next Claim", formatOptionalNotifyDateTime(data.nextClaimAt)],
  ["Reason", "Provider historical reputation reached HIGH."]
])}`.trimEnd()
        )
      }
    }

    /* =========================
    FAUCET STATE
    ========================= */
    function notifyFaucetState(data = {}) {
      const historicalReputation =
        data.historicalReputation || {}
      const state =
        String(data.state || "").toUpperCase()

      const title =
        state === "ATTACK"
          ? "\uD83D\uDEA8 ATTACK MODE ENABLED"
          : state === "RECOVERY"
            ? "\u26A0\uFE0F RECOVERY MODE ENABLED"
            : "\u2705 NORMAL MODE RESTORED"

      const reason =
        Array.isArray(data.reasons)
          ? (
              data.reasons.length
                ? data.reasons.join(", ")
                : "-"
            )
          : safe(data.reason || data.reasons, "-")

      const reward =
        state === "ATTACK"
          ? "Suspicious Mini"
          : formatRewardType(data.rewardType || "normal")

      const rows =
        formatStateRows([
          ["Attack Score", safe(data.attackScore, 0)],
          ["Campaign Confidence", `${safe(data.campaignConfidence, 0)}%`],
          ["Campaign ID", data.campaignId],
          ["Reason", reason],
          ["Targeted Delay", data.targetedDelayMs ? `${Math.ceil(Number(data.targetedDelayMs) / 1000)} seconds` : ""],
          ["Reward", reward],
          ["Historical Reputation Active", data.historicalReputationActive ?? historicalReputation.active],
          ["Historical TTL", data.historicalTTL || data.historicalTtl || historicalReputation.ttl || historicalReputation.ttlLabel]
        ])

      sendTG(
`${formatNotifyHeader(title)}

${rows}`.trimEnd()
      )
    }
    /* =========================
    ADAPTIVE NETWORK COOLDOWN
    ========================= */
    function notifyAdaptiveNetworkCooldown(data = {}) {
      const countries = (data.countries || [])
        .map(country => formatCountryDisplay(country))
        .join(", ")

      if (data.countryBlocked) {
        sendTG(
`${formatNotifyHeader("🚫 NETWORK ADAPTIVE COUNTRY BLOCK")}

${formatRows([
  ["Network", safe(networkReportName(data.network))],
  ["Countries", countries],
  ["Prior Escalation", `Level ${safe(data.level, 1)}`],
  ["Country Block", formatDuration(data.countryBlockMs)],
  ["Blocked Until", formatOptionalNotifyDateTime(data.countryBlocks?.[0]?.blockedUntil)],
  ["Successful Claims", `${safe(data.claimsInWindow, 0)} / ${safe(data.windowMs, 0) / 60000} minutes`],
  ["Dense Burst", `${safe(data.denseClaimCount, 0)} claims within ${safe(data.denseIntervalMs, 0) / 60000} minutes`]
])}`.trimEnd()
        )
        return
      }

      sendTG(
`${formatNotifyHeader("🚨 NETWORK ADAPTIVE COOLDOWN")}

${formatRows([
  ["Network", safe(networkReportName(data.network))],
  ["Burst Countries", countries],
  ["Escalation Level", `Level ${safe(data.level, 1)}`],
  ["Cooldown", formatDuration(data.cooldownMs)],
  ["Cooldown Until", formatOptionalNotifyDateTime(data.cooldownUntil)],
  ["Successful Claims", `${safe(data.claimsInWindow, 0)} / ${safe(data.windowMs, 0) / 60000} minutes`],
  ["Dense Burst", `${safe(data.denseClaimCount, 0)} claims within ${safe(data.denseIntervalMs, 0) / 60000} minutes`],
  ["Escalation Reset", formatOptionalNotifyDateTime(data.escalationExpiresAt)]
])}`.trimEnd()
      )
    }


    /* =========================
    PROVIDER LIMIT
    ========================= */
    function notifyProviderLimit(data) {
      const historicalReputation =
        data.historicalReputation || {}
      const decisionSource =
        data.decisionSource || historicalReputation.decisionSource || ""

      const key =
        providerAlertKey(data)

      if (!reserveProviderLimitNotification(key)) {
        return
      }

      sendTG(
`${formatNotifyHeader("\uD83D\uDEAB PROVIDER LIMIT")}

${formatRows([
  ["Provider", safe(data.provider)],
  ["Network", safe(networkReportName(data.network))],
  ["Blocked Window", safe(data.window || formatDuration(PROVIDER_LIMIT_WINDOW))],
  ["Limit Scope", formatDatacenterLimitScope(data.limitKey)],
  ["Limit Key", safe(data.limitKey)],
  ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""],
  ["Country", formatCountryDisplay(data.country)],
  ["City", data.city],
  ["Status", "Provider limit reached"],
  ["Decision Source", String(decisionSource).toLowerCase().includes("historical") ? decisionSource : ""],
  ["Historical State", String(decisionSource).toLowerCase().includes("historical") ? data.historicalState || historicalReputation.state : ""],
  ["Cooldown Until", String(decisionSource).toLowerCase().includes("historical") ? formatOptionalNotifyDateTime(data.cooldownUntil ?? historicalReputation.cooldownUntil ?? historicalReputation.expireAt ?? historicalReputation.expire_at) : ""]
])}`
      )

    }

  /* =========================
  AUTO REFILL
  ========================= */
  function formatAutoRefillAlert(err) {
    const detail = [
      err?.message,
      err?.shortMessage,
      err?.error?.message,
      err?.info?.responseStatus,
      err?.info?.responseBody,
      err?.code
    ].filter(Boolean).join(" ").toLowerCase()

    if (
      detail.includes("insufficient funds") ||
      detail.includes("insufficient balance")
    ) {
      return {
        reason: "Refill wallet balance is too low",
        action: "Fund the refill wallet before trying again."
      }
    }

    if (
      detail.includes("nonce")
    ) {
      return {
        reason: "Refill transaction sequence is not synchronized",
        action: "Wait for the previous transaction to settle, then try the refill again."
      }
    }

    if (
      detail.includes("replacement") ||
      detail.includes("underpriced") ||
      detail.includes("fee too low")
    ) {
      return {
        reason: "Refill transaction fee is too low",
        action: "Adjust the gas fee or wait for network conditions to stabilize."
      }
    }

    if (
      detail.includes("timeout") ||
      detail.includes("network") ||
      detail.includes("socket") ||
      detail.includes("gateway") ||
      detail.includes(" 429") ||
      detail.includes(" 500") ||
      detail.includes(" 502") ||
      detail.includes(" 503") ||
      detail.includes(" 504")
    ) {
      return {
        reason: "RPC connection for the refill has failed",
        action: "Check the RPC endpoint or use a backup endpoint."
      }
    }

    return {
      reason: "Refill transaction could not be processed",
      action: "Check the server logs for technical details before trying again."
    }
  }

  async function autoRefill(
    network,
    hotWallet,
    balance,
    approved = false
  ) {

    const symbol =
      networkSymbol(network)

    try {

      if (!REFILL_READY) {
        return
      }

      if (
        !approved &&
        !ENABLE_AUTO_REFILL
      ) {
        return
      }

      if (
        refillLocks[network]
      ) {
        return
      }

      if (
        Number(balance) >
        REFILL_THRESHOLD
      ) {
        return
      }

      if (
        !approved &&
        !hasStableLowBalance(
          network
        )
      ) {

        console.log(
          `[AUTO REFILL WAIT] ${networkReportName(network)}`
        )

        return
      }

      if (
        await shouldPauseRefillForAbuse(
          network
        )
      ) {
        return
      }

      if (
        !canAutoRefill(network)
      ) {

        await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB AUTO REFILL LIMIT")}

Network: ${networkReportName(network)}
Limit: ${REFILL_MAX_PER_DAY} per day`
        )

        return
      }

      refillLocks[network] =
        true

      const provider =
        hotWallet.provider

      const refillWallet =
        new ethers.Wallet(
          process.env
            .REFILL_PRIVATE_KEY,
          provider
        )

      const refillValue =
        ethers.parseEther(
          String(
            REFILL_AMOUNT
          )
        )

      const refillBalance =
        await provider.getBalance(
          refillWallet.address
        )

      if (
        refillBalance <
        refillValue
      ) {

        logAutoRefill(
          network,
          "",
          REFILL_AMOUNT,
          symbol,
          "failed",
          "Backup wallet balance too low"
        )

        await sendTG(
`${formatNotifyHeader("\u274C AUTO REFILL FAILED")}

Network: ${networkReportName(network)}
Reason: Backup wallet balance too low`
        )

        return
      }

      await sendTG(
`${formatNotifyHeader("\uD83D\uDD04 AUTO REFILL START")}

Network: ${networkReportName(network)}
Amount: ${REFILL_AMOUNT} ${symbol}

Target: ${hotWallet.address}

Low Since:
${new Date(
  refillLowSince[network]
).toISOString()}`
      )

      const tx =
        await refillWallet
          .sendTransaction({
            to:
              hotWallet.address,

            value:
              refillValue
          })

      await tx.wait()

      logAutoRefill(
        network,
        tx.hash,
        REFILL_AMOUNT,
        symbol,
        "success"
      )

      await sendTG(
`${formatNotifyHeader("\u2705 AUTO REFILL SUCCESS")}

Network: ${networkReportName(network)}
Amount: ${REFILL_AMOUNT} ${symbol}

Explorer: ${networks[network]?.explorer}/tx/${tx.hash}`
      )

      delete refillLowSince[network]

    } catch (err) {

      console.error(
        `[AUTO REFILL ERROR] ${networkReportName(network)}`,
        err.message
      )

      logAutoRefill(
        network,
        "",
        REFILL_AMOUNT,
        symbol,
        "failed",
        err.message
      )

      const alert = formatAutoRefillAlert(err)

      await sendTG(
`${formatNotifyHeader("\u274C AUTO REFILL ERROR")}

Network: ${networkReportName(network)}
Issue: ${alert.reason}
Action: ${alert.action}`
      )

    } finally {

      setTimeout(() => {

        delete refillLocks[network]

      }, REFILL_COOLDOWN)
    }
  }

  async function approveRefill(
    network
  ) {

    if (!networks[network]) {

      await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB REFILL REJECTED")}

Network: ${networkReportName(network)}
Reason: Unknown network`
      )

      return
    }

    if (!REFILL_READY) {

      await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB REFILL REJECTED")}

Network: ${networkReportName(network)}
Reason: Refill wallet is not configured`
      )

      return
    }

    const wallet =
      await getWallet(network)

    const balance =
      await wallet.provider
        .getBalance(
          wallet.address
        )

    const amount =
      Number(
        ethers.formatEther(
          balance
        )
      )

    markLowBalance(
      network,
      amount
    )

    if (
      amount >
      REFILL_THRESHOLD
    ) {

      await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB REFILL REJECTED")}

Network: ${networkReportName(network)}
Balance:
${amount.toFixed(6)}
${networkSymbol(network)}

Reason:
Faucet balance is above refill threshold`
      )

      return
    }

    await autoRefill(
      network,
      wallet,
      amount,
      true
    )
  }

  async function handleTelegramCallback(
    callback
  ) {

    const callbackId =
      callback.id

    const fromId =
      String(
        callback.from?.id || ""
      )

    const chatId =
      String(
        callback.message?.chat?.id || ""
      )

    const data =
      String(
        callback.data || ""
      )

    if (
      !data.startsWith(
        "refill:"
      )
    ) {
      return
    }

    const network =
      data.slice(
        "refill:".length
      )

    if (
      !TG_ADMIN_ID ||
      fromId !== TG_ADMIN_ID
    ) {

      await answerCallbackQuery(
        callbackId,
        "Unauthorized"
      )

      await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB REFILL REJECTED")}

Network: ${networkReportName(network)}

Reason:
Unauthorized Telegram user

User ID:
${safe(fromId)}`
      )

      return
    }

    if (
      process.env.TG_CHAT_ID &&
      chatId &&
      chatId !==
      String(
        process.env.TG_CHAT_ID
      )
    ) {

      await answerCallbackQuery(
        callbackId,
        "Wrong chat"
      )

      await sendTG(
`${formatNotifyHeader("\uD83D\uDEAB REFILL REJECTED")}

Network: ${networkReportName(network)}

Reason:
Telegram chat mismatch

Chat ID:
${safe(chatId)}`
      )

      return
    }

    await answerCallbackQuery(
      callbackId,
      `Refill requested: ${networkReportName(network)}`
    )

    await approveRefill(
      network
    )
  }

  async function pollTelegramCallbacks() {

    const updates =
      await fetchTelegramUpdates()

    for (
      const update of updates
    ) {

      tgUpdateOffset =
        Math.max(
          tgUpdateOffset,
          update.update_id + 1
        )

      if (
        update.callback_query
      ) {

        await handleTelegramCallback(
          update.callback_query
        )
      }
    }
  }

  /* =========================
  RPC HEALTH
  ========================= */
  async function checkRPCHealth() {

    for (
      const net of Object.keys(
        networks
      )
    ) {

      try {

        const config =
          networks[net]

        const provider =
          await createProvider(
            config
          )

        await provider
          .getBlockNumber()

        rpcFailureCount[net] = 0

      } catch (err) {

        rpcFailureCount[net] =
          (
            rpcFailureCount[net] ||
            0
          ) + 1

        if (
          rpcFailureCount[net] <
          RPC_FAILURE_THRESHOLD
        ) {
          continue
        }

        notifyError(
          net,
          err
        )

        try {

          await refreshProvider(
            net
          )

        } catch (e) {

          console.error(
            `[RPC REFRESH FAIL] ${net}`,
            e.message
          )
        }
      }
    }
  }

  /* =========================
  WALLET HEALTH
  ========================= */
  async function checkWalletHealth() {

    for (
      const net of Object.keys(
        networks
      )
    ) {

      try {

        const wallet =
          await getWallet(net)

        const balance =
          await wallet.provider
            .getBalance(
              wallet.address
            )

        const amount =
          Number(
            ethers.formatEther(
              balance
            )
          )

        markLowBalance(
          net,
          amount
        )

        if (
          amount <
          LOW_BALANCE_THRESHOLD
        ) {

          if (!isNetworkEnabled(net)) {
            continue
          }

          notifyLowBalance(
            net,
            amount,
            networkSymbol(net)
          )

          await autoRefill(
            net,
            wallet,
            amount
          )
        }

      } catch (err) {

        notifyError(
          net,
          err
        )
      }
    }
  }

  /* =========================
  DAILY REPORT
  ========================= */
  async function sendDailyReport() {

    try {

      function formatAmount(value) {
        return Number(value || 0)
          .toFixed(8)
          .replace(/\.?0+$/, "")
      }

      const networkRows = []
      const miniRows = []

      for (const net of Object.keys(networks)) {

        const tx =
          db.prepare(`
            SELECT
              COUNT(*) as total,
              SUM(amount) as totalAmount,
              SUM(
                CASE
                  WHEN reward_type = 'suspicious-mini'
                  THEN 1
                  ELSE 0
                END
              ) as miniRewards
            FROM claim_logs
            WHERE network = ?
            AND status = 'success'
            AND DATE(
              datetime(
                created_at / 1000,
                'unixepoch',
                'localtime'
              )
            ) = DATE(
              'now',
              'localtime'
            )
          `).get(net)

        const claims =
          Number(tx?.total || 0)

        const amount =
          Number(tx?.totalAmount || 0)

        const miniRewards =
          Number(tx?.miniRewards || 0)

        if (claims > 0) {
          networkRows.push({
            network: net,
            name: networkReportName(net),
            claims,
            amount,
            symbol: networkSymbol(net),
            miniRewards
          })
        }

        if (miniRewards > 0) {
          miniRows.push({
            name: networkReportName(net),
            miniRewards
          })
        }
      }

      const threats =
        db.prepare(`
          SELECT COUNT(*) as total
          FROM threat_logs
          WHERE DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
        `).get()

      const totalClaimsRow =
        db.prepare(`
          SELECT COUNT(*) as total
          FROM claim_logs
          WHERE status = 'success'
          AND DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
        `).get()

      const totalMiniRewardsRow =
        db.prepare(`
          SELECT COUNT(*) as total
          FROM claim_logs
          WHERE status = 'success'
          AND reward_type = 'suspicious-mini'
          AND DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
        `).get()

      const claimIPs =
        db.prepare(`
          SELECT COUNT(DISTINCT ip) as total
          FROM claim_logs
          WHERE status = 'success'
          AND DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
        `).get()

      const retention =
        db.prepare(`
          WITH today_wallets AS (
            SELECT DISTINCT address
            FROM claim_logs
            WHERE status = 'success'
            AND DATE(
              datetime(
                created_at / 1000,
                'unixepoch',
                'localtime'
              )
            ) = DATE(
              'now',
              'localtime'
            )
          ),
          previous_wallets AS (
            SELECT DISTINCT address
            FROM claim_logs
            WHERE status = 'success'
            AND DATE(
              datetime(
                created_at / 1000,
                'unixepoch',
                'localtime'
              )
            ) >= DATE(
              'now',
              'localtime',
              '-30 days'
            )
            AND DATE(
              datetime(
                created_at / 1000,
                'unixepoch',
                'localtime'
              )
            ) < DATE(
              'now',
              'localtime'
            )
          )
          SELECT
            SUM(
              CASE
                WHEN previous_wallets.address IS NULL
                THEN 1
                ELSE 0
              END
            ) as newWallets,
            SUM(
              CASE
                WHEN previous_wallets.address IS NOT NULL
                THEN 1
                ELSE 0
              END
            ) as returningWallets
          FROM today_wallets
          LEFT JOIN previous_wallets
          ON previous_wallets.address = today_wallets.address
        `).get()

      const threatIPs =
        db.prepare(`
          SELECT COUNT(DISTINCT ip) as total
          FROM threat_logs
          WHERE DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
        `).get()

      const countryRows =
        db.prepare(`
          SELECT
            country,
            COUNT(*) as total
          FROM claim_logs
          WHERE status = 'success'
          AND country IS NOT NULL
          AND country != ''
          AND DATE(
            datetime(
              created_at / 1000,
              'unixepoch',
              'localtime'
            )
          ) = DATE(
            'now',
            'localtime'
          )
          GROUP BY country
          ORDER BY total DESC
        `).all()

      const totalClaims =
        Number(
          totalClaimsRow?.total || 0
        )

      const totalMiniRewards =
        Number(
          totalMiniRewardsRow?.total || 0
        )

      const totalThreats =
        Number(
          threats?.total || 0
        )

      const totalClaimIPs =
        Number(
          claimIPs?.total || 0
        )

      const newWallets30d =
        Number(
          retention?.newWallets || 0
        )

      const returningWallets30d =
        Number(
          retention?.returningWallets || 0
        )

      const totalThreatIPs =
        Number(
          threatIPs?.total || 0
        )

      networkRows.sort(
        (a, b) => b.claims - a.claims
      )

      miniRows.sort(
        (a, b) => b.miniRewards - a.miniRewards
      )

      let report =
`${formatNotifyHeader("\uD83D\uDCCA DAILY REPORT")}

\uD83C\uDF0D SUMMARY

\u2022 Claims: ${totalClaims} TX
\u2022 Unique IP: ${totalClaimIPs}
\u2022 New (30 Days): ${newWallets30d}
\u2022 Returning (30 Days): ${returningWallets30d}
\u2022 Mini Reward: ${totalMiniRewards} TX

\uD83D\uDEA8 THREATS

\u2022 Threats: ${totalThreats}
\u2022 Threat IP: ${totalThreatIPs}
\u2022 Active Threat IP: ${threatScores.size}
`;

      if (networkRows.length) {
        report +=
`
\uD83C\uDFC6 TOP NETWORKS

`;

        networkRows.forEach((item, index) => {
          report +=
`${index + 1}. ${item.name}: ${item.claims} TX | ${formatAmount(item.amount)} ${item.symbol}\n`;
        });
      }

      if (miniRows.length) {
        report +=
`
\u26A0\uFE0F MINI REWARD

`;

        for (const item of miniRows) {
          report +=
`\u2022 ${item.name}: ${item.miniRewards} TX\n`;
        }
      }

      if (countryRows.length) {
        report +=
`
\uD83C\uDF0E COUNTRY ACTIVITY

`;

        countryRows.forEach((item, index) => {
          report +=
`${index + 1}. ${formatCountryDisplay(item.country)}: ${Number(item.total || 0)} TX\n`;
        });
      }

      const deviceActivity = getDeviceActivity(db, { period: "daily" })
      const deviceReport = formatDeviceActivity(deviceActivity)

      if (deviceReport) {
        report += `\n${deviceReport}\n`
      }

      await sendTG(report)

    } catch (err) {

      console.error(
        "[REPORT ERROR]",
        err
      )
    }
  }

  /* =========================
  MONTHLY REPORT
  ========================= */
  function getBangkokDateParts(date = new Date()) {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone: BANGKOK_TIME_ZONE,
      year: "numeric",
      month: "2-digit",
      day: "2-digit"
    }).formatToParts(date)

    const values = Object.fromEntries(
      parts
        .filter(part => part.type !== "literal")
        .map(part => [part.type, part.value])
    )

    return {
      year: Number(values.year),
      month: Number(values.month),
      day: Number(values.day)
    }
  }

  function getMonthlyReportWindow(date = new Date()) {
    const { year, month } = getBangkokDateParts(date)

    return {
      start: Date.UTC(year, month - 1, 1) - 7 * 60 * 60 * 1000,
      end: Date.UTC(year, month, 1) - 7 * 60 * 60 * 1000,
      label: new Intl.DateTimeFormat("en-US", {
        timeZone: BANGKOK_TIME_ZONE,
        month: "long",
        year: "numeric"
      }).format(date)
    }
  }

  function isLastDayOfMonth(date = new Date()) {
    return new Date(
      date.getFullYear(),
      date.getMonth(),
      date.getDate() + 1
    ).getDate() === 1
  }

  async function sendMonthlyReport() {
    try {
      const { start, end, label } = getMonthlyReportWindow()

      console.log(`[MONTHLY REPORT START] ${label}`)

      const formatAmount = value =>
        Number(value || 0).toFixed(8).replace(/\.?0+$/, "")

      const summary = db.prepare(
        "SELECT COUNT(*) as totalClaims, COUNT(DISTINCT address) as uniqueWallets, COUNT(DISTINCT ip) as uniqueIPs, SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END) as miniRewards FROM claim_logs WHERE status = 'success' AND created_at >= ? AND created_at < ?"
      ).get(start, end)

      const threats = db.prepare(
        "SELECT COUNT(*) as total, COUNT(DISTINCT ip) as uniqueIPs FROM threat_logs WHERE created_at >= ? AND created_at < ?"
      ).get(start, end)

      const refills = db.prepare(
        "SELECT COUNT(*) as total FROM auto_refill_logs WHERE status = 'success' AND created_at >= ? AND created_at < ?"
      ).get(start, end)

      const networkRows = db.prepare(
        "SELECT network, COUNT(*) as claims, SUM(amount) as totalAmount, SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END) as miniRewards FROM claim_logs WHERE status = 'success' AND created_at >= ? AND created_at < ? GROUP BY network ORDER BY claims DESC LIMIT 10"
      ).all(start, end)

      const countryRows = db.prepare(
        "SELECT country, COUNT(*) as claims FROM claim_logs WHERE status = 'success' AND country IS NOT NULL AND country != '' AND created_at >= ? AND created_at < ? GROUP BY country ORDER BY claims DESC LIMIT 10"
      ).all(start, end)

      const reportRows = [
        formatNotifyHeader("📊 MONTHLY REPORT"),
        "",
        "Period: " + label,
        "",
        "🌍 SUMMARY",
        "",
        "• Claims: " + Number(summary?.totalClaims || 0).toLocaleString("en-US") + " TX",
        "• Unique Wallets: " + Number(summary?.uniqueWallets || 0).toLocaleString("en-US"),
        "• Unique IP: " + Number(summary?.uniqueIPs || 0).toLocaleString("en-US"),
        "• Mini Reward: " + Number(summary?.miniRewards || 0).toLocaleString("en-US") + " TX",
        "",
        "🚨 THREATS",
        "",
        "• Threats: " + Number(threats?.total || 0).toLocaleString("en-US"),
        "• Threat IP: " + Number(threats?.uniqueIPs || 0).toLocaleString("en-US"),
        "",
        "🔄 AUTO REFILL",
        "",
        "• Successful Refill: " + Number(refills?.total || 0).toLocaleString("en-US")
      ]

      if (networkRows.length) {
        reportRows.push("", "🏆 TOP NETWORKS", "")

        networkRows.forEach((item, index) => {
          const miniRewards = Number(item.miniRewards || 0)
          const miniLabel = miniRewards ? " | Mini: " + miniRewards : ""

          reportRows.push(
            (index + 1) + ". " +
            networkReportName(item.network) + ": " +
            Number(item.claims || 0).toLocaleString("en-US") + " TX | " +
            formatAmount(item.totalAmount) + " " +
            networkSymbol(item.network) +
            miniLabel
          )
        })
      }

      if (countryRows.length) {
        reportRows.push("", "🌎 COUNTRY ACTIVITY", "")

        countryRows.forEach((item, index) => {
          reportRows.push(
            (index + 1) + ". " +
            formatCountryDisplay(item.country) + ": " +
            Number(item.claims || 0).toLocaleString("en-US") + " TX"
          )
        })
      }

      const deviceReport = formatDeviceActivity(
        getDeviceActivity(db, { start, end })
      )

      if (deviceReport) {
        reportRows.push("", deviceReport)
      }

      const sent = await sendTG(reportRows.join("\n"))

      console.log(
        sent
          ? `[MONTHLY REPORT SENT] ${label}`
          : `[MONTHLY REPORT FAILED] ${label}`
      )
    } catch (err) {
      console.error("[MONTHLY REPORT ERROR]", err)
    }
  }

  /* =========================
  SCHEDULE
  ========================= */
  cron.schedule(
    "*/10 * * * *",
    async () => {

      await checkRPCHealth()
      await checkWalletHealth()
    }
  )

  cron.schedule("59 23 * * *", async () => {
    await sendDailyReport()
  })

  cron.schedule("59 23 * * *", async () => {
    if (isLastDayOfMonth()) await sendMonthlyReport()
  })

  /* =========================
  TELEGRAM POLLING LOOP
  ========================= */
  let tgPolling = false

  async function startTelegramPolling() {

    if (tgPolling) {
      return
    }

    tgPolling = true

    while (true) {

      try {

        await pollTelegramCallbacks()

      } catch (err) {

        console.error(
          "[TG CALLBACK POLL ERROR]",
          err.message
        )

        /* =========================
        ERROR BACKOFF
        ========================= */
        await new Promise(resolve =>
          setTimeout(resolve, 5000)
        )
      }

      await new Promise(resolve =>
        setTimeout(
          resolve,
          TG_POLLING_INTERVAL
        )
      )
    }
  }

  /* =========================
  START TELEGRAM POLLING
  ========================= */
  if (
    ENABLE_REFILL_BUTTON &&
    REFILL_READY &&
    TG_ADMIN_ID
  ) {
    startTelegramPolling()
  }

  /* =========================
  BOOT
  ========================= */
  sendTG(
`${formatNotifyHeader("\uD83D\uDFE2 EVM MONITOR ONLINE")}

RPC Monitor Active
Wallet Monitor Active
Threat Monitor Active
Daily Report Active

Auto Refill:
${ENABLE_AUTO_REFILL && REFILL_READY ? "Active" : "Inactive"}

Refill Button:
${ENABLE_REFILL_BUTTON && REFILL_READY && TG_ADMIN_ID ? "Active" : "Inactive"}`
  )

  /* =========================
  EXPORT
  ========================= */
  return {
    notifyTx,
    notifyLowBalance,
    notifyError,
    notifyAbuse,
    notifyThreat,
    notifyAdaptiveFrontGate,
    notifyHistoricalReputation,
    notifyFaucetState,
    notifyProviderLimit,
    autoRefill,
    approveRefill,
    sendDailyReport,
    sendMonthlyReport,
    checkRPCHealth,
    checkWalletHealth,
    notifyAdaptiveNetworkCooldown
  }
}
