const crypto = require("crypto")
const fs = require("fs")
const path = require("path")

// Device-security settings deliberately live in home/.env so every EVM and
// non-EVM process evaluates the same policy. Only DEVICE_SECURITY_* keys are
// loaded here; chain credentials remain owned by their respective services.
function loadDeviceSecurityEnv() {
  const file = path.join(__dirname, "..", ".env")
  if (!fs.existsSync(file)) return

  for (const rawLine of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#")) continue
    const match = line.match(/^(DEVICE_SECURITY_[A-Z0-9_]+)\s*=\s*(.*)$/)
    if (!match) continue
    let [, key, value] = match
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1)
    }
    process.env[key] = value
  }
}

loadDeviceSecurityEnv()

function valueOrUnknown(value, fallback = "Unknown") {
  const text = String(value || "").trim()
  return text || fallback
}

function versionOf(userAgent, expression) {
  const match = String(userAgent || "").match(expression)
  return match?.[1] ? ` ${match[1].replace(/_/g, ".")}` : ""
}

const CLIENT_HINT_HEADERS = [
  "sec-ch-ua",
  "sec-ch-ua-full-version-list",
  "sec-ch-ua-platform",
  "sec-ch-ua-platform-version",
  "sec-ch-ua-mobile",
  "sec-ch-ua-model"
]

function cleanClientHint(value, limit = 512) {
  return String(value || "").replace(/[\r\n]/g, "").trim().slice(0, limit)
}

function getClientHints(headers = {}) {
  return Object.fromEntries(
    CLIENT_HINT_HEADERS.map(header => [header, cleanClientHint(headers[header])])
      .filter(([, value]) => value)
  )
}

function setClientHintsHeaders(response) {
  response.setHeader("Accept-CH", "Sec-CH-UA, Sec-CH-UA-Full-Version-List, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Mobile, Sec-CH-UA-Model")
  response.setHeader("Permissions-Policy", "ch-ua=(self), ch-ua-full-version-list=(self), ch-ua-platform=(self), ch-ua-platform-version=(self), ch-ua-mobile=(self), ch-ua-model=(self)")
}

function normalizeClientHints(input = {}) {
  if (!input) return {}
  if (typeof input === "string") {
    try { return normalizeClientHints(JSON.parse(input)) } catch (_) { return { "sec-ch-ua": input } }
  }
  return Object.fromEntries(
    CLIENT_HINT_HEADERS.map(header => [header, cleanClientHint(input[header])])
      .filter(([, value]) => value)
  )
}

function clientHintBrand(clientHints) {
  const hints = normalizeClientHints(clientHints)
  const fullList = hints["sec-ch-ua-full-version-list"] || hints["sec-ch-ua"] || ""
  const entries = [...fullList.matchAll(/"([^"]+)"\s*;\s*v="([^"]+)"/g)]
    .map(([, brand, version]) => ({ brand, version }))
  return entries.find(entry => !/^Not[ _]A[ _]Brand$/i.test(entry.brand) && !/^Chromium$/i.test(entry.brand)) || null
}

function browserFromUserAgent(userAgent, clientHints = {}) {
  const ua = String(userAgent || "")
  const lower = ua.toLowerCase()
  const hints = JSON.stringify(normalizeClientHints(clientHints)).toLowerCase()
  const brand = clientHintBrand(clientHints)

  if (/bot|crawler|spider|slurp|facebookexternalhit/i.test(ua)) return "Bot"
  if (brand?.brand && /brave/i.test(brand.brand)) return `Brave ${brand.version}`
  if (brand?.brand && /microsoft edge/i.test(brand.brand)) return `Microsoft Edge ${brand.version}`
  if (brand?.brand && /google chrome/i.test(brand.brand)) return `Chrome ${brand.version}`
  if (lower.includes("brave") || hints.includes("brave")) return `Brave${versionOf(ua, /Brave\/([\d.]+)/i)}`
  if (/edg\/|edgios\/|edga\//i.test(ua)) return `Microsoft Edge${versionOf(ua, /Edg(?:A|iOS)?\/([\d.]+)/i)}`
  if (/opr\/|opera\//i.test(ua)) return `Opera${versionOf(ua, /(?:OPR|Opera)\/([\d.]+)/i)}`
  if (/samsungbrowser\//i.test(ua)) return `Samsung Internet${versionOf(ua, /SamsungBrowser\/([\d.]+)/i)}`
  if (/firefox\/|fxios\//i.test(ua)) return `Firefox${versionOf(ua, /(?:Firefox|FxiOS)\/([\d.]+)/i)}`
  if (/crios\//i.test(ua)) return `Chrome${versionOf(ua, /CriOS\/([\d.]+)/i)}`
  if (/chrome\/|chromium\//i.test(ua)) return `Chrome${versionOf(ua, /(?:Chrome|Chromium)\/([\d.]+)/i)}`
  if (/safari\//i.test(ua)) return `Safari${versionOf(ua, /Version\/([\d.]+)/i)}`

  return "Unknown"
}

function operatingSystemFromUserAgent(userAgent, clientHints = {}) {
  const ua = String(userAgent || "")
  const hints = normalizeClientHints(clientHints)
  const platform = cleanClientHint(hints["sec-ch-ua-platform"]).replace(/^"|"$/g, "")
  const version = cleanClientHint(hints["sec-ch-ua-platform-version"]).replace(/^"|"$/g, "")

  if (/^windows$/i.test(platform)) {
    const major = Number(version.split(".")[0])
    if (Number.isFinite(major) && major >= 13) return "Windows 11"
    if (version) return "Windows 10"
    return "Windows"
  }
  if (/^android$/i.test(platform)) return version ? `Android ${version.split(".")[0]}` : "Android"
  if (/^macos$/i.test(platform)) return version ? `macOS ${version}` : "macOS"
  if (/^ios$/i.test(platform)) return version ? `iOS ${version}` : "iOS"
  if (/^chrome os$/i.test(platform)) return "ChromeOS"

  if (/android/i.test(ua)) return `Android${versionOf(ua, /Android\s+([\d.]+)/i)}`
  if (/iphone|ipad|ipod/i.test(ua)) return `iOS${versionOf(ua, /OS\s+([\d_]+)/i)}`
  if (/windows nt/i.test(ua)) return `Windows${versionOf(ua, /Windows NT\s+([\d.]+)/i)}`
  if (/cros/i.test(ua)) return "ChromeOS"
  if (/mac os x/i.test(ua)) return `macOS${versionOf(ua, /Mac OS X\s+([\d_]+)/i)}`
  if (/linux/i.test(ua)) return "Linux"

  return "Unknown"
}

function deviceTypeFromUserAgent(userAgent, clientHints = {}) {
  const ua = String(userAgent || "")
  const mobile = normalizeClientHints(clientHints)["sec-ch-ua-mobile"]

  if (/bot|crawler|spider|slurp/i.test(ua)) return "Bot"
  if (mobile === "?1") return "Mobile"
  if (/ipad|tablet|kindle|silk\/|playbook/i.test(ua)) return "Tablet"
  if (mobile === "?0") return "Desktop"
  if (/mobi|iphone|ipod|android.*mobile|windows phone/i.test(ua)) return "Mobile"
  if (ua) return "Desktop"

  return "Unknown"
}

function parseDeviceInfo({ userAgent = "", clientHints = "" } = {}) {
  return {
    browser: browserFromUserAgent(userAgent, clientHints),
    operatingSystem: operatingSystemFromUserAgent(userAgent, clientHints),
    device: deviceTypeFromUserAgent(userAgent, clientHints)
  }
}

function formatDeviceInfo(input = {}) {
  const info = parseDeviceInfo(
    typeof input === "string" ? { userAgent: input } : input
  )

  return [
    ["Browser", info.browser],
    ["OS", info.operatingSystem],
    ["Device", info.device]
  ]
}

function topRows(counter, limit) {
  return Array.from(counter.entries())
    .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
    .slice(0, limit)
    .map(([label, total]) => ({ label, total }))
}

function summarizeDeviceActivity(records = [], limit = 5) {
  const browsers = new Map()
  const operatingSystems = new Map()
  const devices = new Map()

  for (const record of records) {
    const info = parseDeviceInfo(typeof record === "string" ? { userAgent: record } : record)
    browsers.set(info.browser, (browsers.get(info.browser) || 0) + 1)
    operatingSystems.set(info.operatingSystem, (operatingSystems.get(info.operatingSystem) || 0) + 1)
    devices.set(info.device, (devices.get(info.device) || 0) + 1)
  }

  const activity = {
    browsers: topRows(browsers, limit),
    operatingSystems: topRows(operatingSystems, limit),
    devices: topRows(devices, limit)
  }

  return activity.browsers.length ? activity : null
}

function getDeviceActivity(db, { period, start, end, limit = 5 } = {}) {
  try {
    let query = ""
    let bindings = []

    if (period === "daily") {
      query = `
        SELECT user_agent AS userAgent, client_hints AS clientHints
        FROM claim_logs
        WHERE status = 'success'
        AND user_agent IS NOT NULL
        AND user_agent != ''
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `
    } else if (Number.isFinite(start) && Number.isFinite(end)) {
      query = `
        SELECT user_agent AS userAgent, client_hints AS clientHints
        FROM claim_logs
        WHERE status = 'success'
        AND user_agent IS NOT NULL
        AND user_agent != ''
        AND created_at >= ?
        AND created_at < ?
      `
      bindings = [start, end]
    } else {
      return null
    }

    return summarizeDeviceActivity(
      db.prepare(query).all(...bindings).map(row => ({
        userAgent: row.userAgent,
        clientHints: row.clientHints
      })),
      limit
    )
  } catch (_) {
    return null
  }
}

function formatDeviceActivity(activity) {
  if (!activity?.browsers?.length) return ""

  const list = rows => rows
    .map((row, index) => `${index + 1}. ${valueOrUnknown(row.label)}: ${Number(row.total || 0)} TX`)
    .join("\n")

  return [
    "📱 DEVICE ACTIVITY",
    "",
    "Browsers:",
    list(activity.browsers),
    "",
    "Operating Systems:",
    list(activity.operatingSystems),
    "",
    "Device Types:",
    list(activity.devices)
  ].join("\n")
}

function deviceSecurityNumber(name, fallback, minimum = 0) {
  const value = Number(process.env[name])
  return Number.isFinite(value) ? Math.max(minimum, Math.floor(value)) : fallback
}

function getDeviceSecurityConfig() {
  const enabled = String(process.env.DEVICE_SECURITY_ENABLED || "0").trim() === "1"
  const requestedMode = String(process.env.DEVICE_SECURITY_MODE || "enforce").trim().toLowerCase()
  const mode = enabled && ["observe", "enforce"].includes(requestedMode)
    ? requestedMode
    : "off"

  return {
    enabled: mode !== "off",
    mode,
    secret: String(process.env.DEVICE_SECURITY_SECRET || process.env.VERIFY_SECRET || "").trim(),
    windowMs: deviceSecurityNumber("DEVICE_SECURITY_WINDOW_MS", 60 * 60 * 1000, 60 * 1000),
    claimThreshold: deviceSecurityNumber("DEVICE_SECURITY_CLAIM_THRESHOLD", 20, 2),
    denseClaimCount: deviceSecurityNumber("DEVICE_SECURITY_DENSE_CLAIM_COUNT", 10, 2),
    denseIntervalMs: deviceSecurityNumber("DEVICE_SECURITY_DENSE_INTERVAL_MS", 10 * 60 * 1000, 1000),
    level1Ms: deviceSecurityNumber("DEVICE_SECURITY_LEVEL_1_MS", 5 * 60 * 1000, 60 * 1000),
    level2Ms: deviceSecurityNumber("DEVICE_SECURITY_LEVEL_2_MS", 15 * 60 * 1000, 60 * 1000),
    level3Ms: deviceSecurityNumber("DEVICE_SECURITY_LEVEL_3_MS", 30 * 60 * 1000, 60 * 1000),
    escalationResetMs: deviceSecurityNumber("DEVICE_SECURITY_ESCALATION_RESET_MS", 6 * 60 * 60 * 1000, 60 * 1000)
  }
}

// The profile key intentionally contains no wallet, IP, provider, city, or
// country. IP and network values are hashed telemetry only; they never
// influence cooldown or block decisions.
function createDeviceKey({ userAgent = "", clientHints = {} } = {}, secret = "") {
  const info = parseDeviceInfo({ userAgent, clientHints })
  const hints = normalizeClientHints(clientHints)
  const model = cleanClientHint(hints["sec-ch-ua-model"], 160).toLowerCase()
  const profile = JSON.stringify({
    browser: info.browser,
    operatingSystem: info.operatingSystem,
    device: info.device,
    model
  })

  return crypto.createHmac("sha256", String(secret)).update(profile).digest("hex")
}

function normalizeDeviceIP(value = "") {
  let ip = String(value || "").trim()
  if (ip.startsWith("::ffff:")) ip = ip.slice(7)
  if (!ip) return ""

  // Use an IPv6 /64 prefix. It detects meaningful residential rotation while
  // avoiding storage of the full IPv6 address.
  if (ip.includes(":")) {
    const [leftText, rightText] = ip.split("::")
    const left = leftText ? leftText.split(":") : []
    const right = rightText ? rightText.split(":") : []
    const sections = ip.includes("::")
      ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
      : ip.split(":")
    ip = sections.slice(0, 4).map(part => (part || "0").toLowerCase().padStart(4, "0")).join(":")
  }

  return ip
}

function createDeviceIPKey(ip, secret) {
  const normalized = normalizeDeviceIP(ip)
  return normalized
    ? crypto.createHmac("sha256", String(secret)).update(`ip:${normalized}`).digest("hex")
    : ""
}

function createDeviceSecurity({ Database, dataDir = path.join(__dirname, "..", "data"), logger = console, now = () => Date.now() } = {}) {
  const config = getDeviceSecurityConfig()
  const disabled = {
    enabled: false,
    mode: "off",
    check: () => ({ blocked: false, action: "allow" }),
    getSnapshot: () => ({ enabled: false, mode: "off" })
  }

  if (!config.enabled) return disabled
  if (typeof Database !== "function") throw new Error("Device security requires a better-sqlite3 Database constructor")
  if (!config.secret) throw new Error("DEVICE_SECURITY_SECRET is required when device security is enabled")

  fs.mkdirSync(dataDir, { recursive: true })
  const db = new Database(path.join(dataDir, "device-security.db"))
  db.pragma("journal_mode = WAL")
  db.pragma("busy_timeout = 5000")
  db.pragma("synchronous = NORMAL")
  db.exec(`
    CREATE TABLE IF NOT EXISTS device_security_events (
      device_key TEXT NOT NULL,
      ip_key TEXT NOT NULL DEFAULT '',
      network TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS device_security_states (
      device_key TEXT PRIMARY KEY,
      score INTEGER NOT NULL DEFAULT 0,
      score_updated_at INTEGER NOT NULL DEFAULT 0,
      cooldown_until INTEGER NOT NULL DEFAULT 0,
      blocked_until INTEGER NOT NULL DEFAULT 0,
      level INTEGER NOT NULL DEFAULT 0,
      escalation_expires_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_device_security_events_window
      ON device_security_events(device_key, created_at);
    CREATE INDEX IF NOT EXISTS idx_device_security_events_expiry
      ON device_security_events(created_at);
  `)
  try { db.exec("ALTER TABLE device_security_events ADD COLUMN ip_key TEXT NOT NULL DEFAULT ''") } catch (error) {
    if (!/duplicate column/i.test(String(error?.message || ""))) throw error
  }
  try { db.exec("ALTER TABLE device_security_events ADD COLUMN network TEXT NOT NULL DEFAULT ''") } catch (error) {
    if (!/duplicate column/i.test(String(error?.message || ""))) throw error
  }
  try { db.exec("ALTER TABLE device_security_states ADD COLUMN level INTEGER NOT NULL DEFAULT 0") } catch (error) {
    if (!/duplicate column/i.test(String(error?.message || ""))) throw error
  }
  try { db.exec("ALTER TABLE device_security_states ADD COLUMN escalation_expires_at INTEGER NOT NULL DEFAULT 0") } catch (error) {
    if (!/duplicate column/i.test(String(error?.message || ""))) throw error
  }

  const cleanupEvents = db.prepare("DELETE FROM device_security_events WHERE created_at < ?")
  const insertEvent = db.prepare("INSERT INTO device_security_events(device_key, ip_key, network, created_at) VALUES(?, ?, ?, ?)")
  const countEvents = db.prepare("SELECT COUNT(*) AS total FROM device_security_events WHERE device_key = ? AND created_at >= ?")
  const getRecentEvents = db.prepare("SELECT created_at FROM device_security_events WHERE device_key = ? AND created_at >= ? ORDER BY created_at DESC LIMIT ?")
  const countDistinctIPs = db.prepare("SELECT COUNT(DISTINCT ip_key) AS total FROM device_security_events WHERE device_key = ? AND ip_key != '' AND created_at >= ?")
  const countDistinctNetworks = db.prepare("SELECT COUNT(DISTINCT network) AS total FROM device_security_events WHERE device_key = ? AND network != '' AND created_at >= ?")
  const getState = db.prepare("SELECT * FROM device_security_states WHERE device_key = ?")
  const upsertState = db.prepare(`
    INSERT INTO device_security_states(device_key, score, score_updated_at, cooldown_until, blocked_until, level, escalation_expires_at)
    VALUES(?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(device_key) DO UPDATE SET
      score = excluded.score,
      score_updated_at = excluded.score_updated_at,
      cooldown_until = excluded.cooldown_until,
      blocked_until = excluded.blocked_until,
      level = excluded.level,
      escalation_expires_at = excluded.escalation_expires_at
  `)

  const cooldownByLevel = [config.level1Ms, config.level2Ms, config.level3Ms]

  function hasDenseRecentBurst(records) {
    if (records.length < config.denseClaimCount) return false
    const newest = Number(records[0]?.created_at || 0)
    const oldest = Number(records[config.denseClaimCount - 1]?.created_at || 0)
    return !!newest && !!oldest && newest - oldest <= config.denseIntervalMs
  }

  let lastCleanupAt = 0
  const applyCheck = db.transaction(({ userAgent, clientHints, ip, network }) => {
    const current = now()
    if (current - lastCleanupAt >= config.windowMs) {
      cleanupEvents.run(current - config.windowMs)
      lastCleanupAt = current
    }

    const deviceInfo = parseDeviceInfo({ userAgent, clientHints })
    const deviceKey = createDeviceKey({ userAgent, clientHints }, config.secret)
    const notificationKey = `DEVICE:${deviceKey.slice(0, 16)}`
    const ipKey = createDeviceIPKey(ip, config.secret)
    const networkName = String(network || "").trim().toLowerCase().slice(0, 80)
    const previous = getState.get(deviceKey) || {
      cooldown_until: 0,
      level: 0,
      escalation_expires_at: 0
    }

    const existingCooldownUntil = Number(previous.cooldown_until || 0)
    const existingLevel = Number(previous.level || 0)
    if (config.mode === "enforce" && existingCooldownUntil > current) {
      return {
        blocked: true,
        threat: true,
        action: `cooldown-level-${Math.max(1, existingLevel)}`,
        code: "DEVICE_ADAPTIVE_COOLDOWN",
        eventCount: Number(countEvents.get(deviceKey, current - config.windowMs)?.total || 0),
        denseCount: config.denseClaimCount,
        score: existingLevel,
        uniqueIPs: Number(countDistinctIPs.get(deviceKey, current - config.windowMs)?.total || 0),
        uniqueNetworks: Number(countDistinctNetworks.get(deviceKey, current - config.windowMs)?.total || 0),
        retryAfterMs: existingCooldownUntil - current,
        deviceInfo,
        notificationKey
      }
    }

    insertEvent.run(deviceKey, ipKey, networkName, current)
    const eventCount = Number(countEvents.get(deviceKey, current - config.windowMs)?.total || 0)
    const recentEvents = getRecentEvents.all(deviceKey, current - config.windowMs, config.denseClaimCount)
    const uniqueIPs = Number(countDistinctIPs.get(deviceKey, current - config.windowMs)?.total || 0)
    const uniqueNetworks = Number(countDistinctNetworks.get(deviceKey, current - config.windowMs)?.total || 0)
    const denseBurst = hasDenseRecentBurst(recentEvents)
    const adaptiveTrigger = eventCount >= config.claimThreshold && denseBurst
    const priorLevel = Number(previous.escalation_expires_at || 0) > current
      ? existingLevel
      : 0
    const level = adaptiveTrigger
      ? Math.min(priorLevel + 1, cooldownByLevel.length)
      : priorLevel
    const cooldownUntil = adaptiveTrigger && config.mode === "enforce"
      ? current + cooldownByLevel[level - 1]
      : existingCooldownUntil
    const escalationExpiresAt = adaptiveTrigger
      ? current + config.escalationResetMs
      : Number(previous.escalation_expires_at || 0)

    upsertState.run(deviceKey, level, current, cooldownUntil, 0, level, escalationExpiresAt)

    if (config.mode !== "enforce") {
      return {
        blocked: false,
        threat: adaptiveTrigger,
        action: adaptiveTrigger ? `observed-level-${level}` : "allow",
        eventCount,
        denseCount: config.denseClaimCount,
        score: level,
        uniqueIPs,
        uniqueNetworks,
        deviceInfo,
        notificationKey
      }
    }
    if (cooldownUntil > current) {
      return {
        blocked: true,
        action: `cooldown-level-${level}`,
        code: "DEVICE_ADAPTIVE_COOLDOWN",
        eventCount,
        denseCount: config.denseClaimCount,
        score: level,
        uniqueIPs,
        uniqueNetworks,
        retryAfterMs: cooldownUntil - current,
        deviceInfo,
        notificationKey,
        threat: true
      }
    }
    return { blocked: false, threat: false, action: "allow", eventCount, denseCount: config.denseClaimCount, score: level, uniqueIPs, uniqueNetworks, deviceInfo, notificationKey }
  })

  return {
    enabled: true,
    mode: config.mode,
    check(input = {}) {
      try {
        return applyCheck(input)
      } catch (error) {
        logger.error("[DEVICE SECURITY ERROR]", error.message)
        // Do not make the faucet unavailable because telemetry storage is busy.
        return { blocked: false, action: "unavailable" }
      }
    },
    getSnapshot: () => ({ enabled: true, mode: config.mode })
  }
}

function buildMonthlyReport(db, {
  title = "📊 MONTHLY REPORT",
  symbol = "TOKEN",
  formatHeader = value => value,
  formatCountry = value => value
} = {}) {
  const now = new Date()
  const start = new Date(now.getFullYear(), now.getMonth(), 1).getTime()
  const end = new Date(now.getFullYear(), now.getMonth() + 1, 1).getTime()
  const label = new Intl.DateTimeFormat("en-US", {
    month: "long",
    year: "numeric"
  }).format(now)
  const summary = db.prepare(`
    SELECT COUNT(*) AS totalClaims, SUM(amount) AS totalAmount,
      COUNT(DISTINCT wallet) AS uniqueWallets, COUNT(DISTINCT ip) AS uniqueIPs,
      SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END) AS miniRewards,
      AVG(response_time) AS averageLatency
    FROM claim_logs
    WHERE status = 'success' AND created_at >= ? AND created_at < ?
  `).get(start, end)
  const threats = db.prepare(`
    SELECT COUNT(*) AS total, COUNT(DISTINCT ip) AS uniqueIPs
    FROM threat_logs WHERE created_at >= ? AND created_at < ?
  `).get(start, end)
  const countries = db.prepare(`
    SELECT country, COUNT(*) AS claims FROM claim_logs
    WHERE status = 'success' AND country IS NOT NULL AND country != ''
      AND created_at >= ? AND created_at < ?
    GROUP BY country ORDER BY claims DESC LIMIT 10
  `).all(start, end)
  const amount = Number(summary?.totalAmount || 0).toFixed(8).replace(/\.?0+$/, "") || "0"
  const rows = [
    formatHeader(title), "", `Period: ${label}`, "", "🌍 SUMMARY", "",
    `• Claims: ${Number(summary?.totalClaims || 0).toLocaleString("en-US")} TX`,
    `• Total Sent: ${amount} ${symbol}`,
    `• Unique Wallets: ${Number(summary?.uniqueWallets || 0).toLocaleString("en-US")}`,
    `• Unique IP: ${Number(summary?.uniqueIPs || 0).toLocaleString("en-US")}`,
    `• Mini Reward: ${Number(summary?.miniRewards || 0).toLocaleString("en-US")} TX`,
    `• Avg Speed: ${Math.round(Number(summary?.averageLatency || 0))}ms`,
    "", "🚨 THREATS", "",
    `• Threats: ${Number(threats?.total || 0).toLocaleString("en-US")}`,
    `• Threat IP: ${Number(threats?.uniqueIPs || 0).toLocaleString("en-US")}`
  ]

  if (countries.length) {
    rows.push("", "🌎 COUNTRY ACTIVITY", "")
    countries.forEach((row, index) => {
      rows.push(`${index + 1}. ${formatCountry(row.country)}: ${Number(row.claims || 0).toLocaleString("en-US")} TX`)
    })
  }

  const deviceReport = formatDeviceActivity(getDeviceActivity(db, { start, end }))
  if (deviceReport) rows.push("", deviceReport)

  return rows.join("\n")
}

module.exports = {
  parseDeviceInfo,
  getClientHints,
  setClientHintsHeaders,
  createDeviceKey,
  createDeviceSecurity,
  formatDeviceInfo,
  summarizeDeviceActivity,
  getDeviceActivity,
  formatDeviceActivity,
  buildMonthlyReport
}
