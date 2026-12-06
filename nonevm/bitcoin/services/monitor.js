const cron = require("node-cron")
const { formatDeviceInfo, getDeviceActivity, formatDeviceActivity, buildMonthlyReport } = require("../../../home/services/device")

/* =========================
FETCH COMPATIBILITY
========================= */
const fetchFn =
  global.fetch ||
  ((...args) =>
    import("node-fetch").then(({ default: fetch }) => fetch(...args)))

module.exports = function ({
  db,
  network,
  getCurrentRpc,
  refreshConnection,
  checkProvider,
  getWalletBalanceBtc,
  threatScores
}) {
  /* =========================
  ALERT CACHE
  ========================= */
  const lastLowBalanceAlert = {}
  const lastAbuseAlert = {}
  const lastRpcDownAlert = {}
  const lastRpcSlowAlert = {}
  const lastRpcSwitchAlert = {}
  const lastThreatAlert = {}

  /* =========================
  FAILURE COUNT
  ========================= */
  let rpcFailureCount = 0
  let rpcSlowCount = 0

  /* =========================
  CONFIG
  ========================= */
  const LOW_BALANCE_THRESHOLD = Number(
    process.env.LOW_BALANCE_ALERT_BTC || process.env.MINIMUM_RESERVE_BTC || 0.0001
  )
  const LOW_BALANCE_COOLDOWN = Number(
    process.env.LOW_BALANCE_COOLDOWN_MS || 60 * 60 * 1000
  )
  const ABUSE_COOLDOWN = Number(process.env.ABUSE_COOLDOWN_MS || 10 * 60 * 1000)
  const THREAT_COOLDOWN = Number(process.env.THREAT_COOLDOWN_MS || 5 * 60 * 1000)
  const RPC_ALERT_COOLDOWN = Number(
    process.env.RPC_ALERT_COOLDOWN_MS || 10 * 60 * 1000
  )
  const RPC_FAILURE_THRESHOLD = Number(process.env.RPC_FAILURE_THRESHOLD || 3)
  const RPC_SLOW_MS = Number(process.env.RPC_SLOW_MS || 15000)
  const RPC_SLOW_THRESHOLD = Number(process.env.RPC_SLOW_THRESHOLD || 3)
  const TG_TIMEOUT = Number(process.env.TG_TIMEOUT_MS || 10000)

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_claim_logs_status_created_wallet
    ON claim_logs(status, created_at, wallet);

    CREATE INDEX IF NOT EXISTS idx_claim_logs_country_created
    ON claim_logs(country, created_at);

    CREATE TABLE IF NOT EXISTS provider_notification_locks (
      key TEXT PRIMARY KEY,
      notify_until INTEGER,
      created_at INTEGER,
      updated_at INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_provider_notification_locks_until
    ON provider_notification_locks(notify_until);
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
  async function sendTG(message) {
    let timer = null

    try {
      if (!process.env.TG_TOKEN || !process.env.TG_CHAT_ID) {
        return
      }

      const controller = new AbortController()
      timer = setTimeout(() => controller.abort(), TG_TIMEOUT)

      await fetchFn(
        `https://api.telegram.org/bot${process.env.TG_TOKEN}/sendMessage`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            chat_id: process.env.TG_CHAT_ID,
            text: message,
            disable_web_page_preview: true
          }),
          signal: controller.signal
        }
      )
    } catch (err) {
      console.error("[TG ERROR]", err.message)
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

  /* =========================
  HELPERS
  ========================= */
  function safe(value, fallback = "-") {
    if (value === undefined || value === null || value === "") {
      return fallback
    }

    if (typeof value === "object") {
      return JSON.stringify(value).slice(0, 700)
    }

    return String(value)
  }

  function hasDisplayValue(value) {
    if (value === undefined || value === null) {
      return false
    }

    const text = String(value).trim().toLowerCase()

    return (
      text !== "" &&
      text !== "undefined" &&
      text !== "null" &&
      text !== "-"
    )
  }

  function formatRows(rows) {
    return rows
      .filter(([, value]) => hasDisplayValue(value))
      .map(([label, value]) => `${label}: ${safe(value)}`)
      .join("\n")
  }

  function isCooldownActive(cache, key, ttl) {
    const current = Date.now()
    const last = cache[key]

    if (last && current - last < ttl) return true

    cache[key] = current
    return false
  }

  function providerName(intel) {
    if (!intel) {
      return "Unknown"
    }

    if (intel.datacenterProvider) {
      return intel.datacenterProvider
    }

    const asn = String(intel.asn || "").trim()
    const rawOrg = String(intel.provider || intel.org || "").trim()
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

  function escapeRegExp(value = "") {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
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

  function isRpcError(err) {
    const msg = String(err?.message || "").toLowerCase()

    return [
      "timeout",
      "network",
      "socket",
      "429",
      "503",
      "fetch",
      "utxo",
      "mempool",
      "bitcoin core",
      "rpc"
    ].some(item => msg.includes(item))
  }

  function activeThreatSize() {
    return threatScores?.size || 0
  }

  function networkReportName() {
    return (
      network.reportName ||
      network.shortName ||
      network.name ||
      network.slug ||
      "Bitcoin Testnet4"
    )
  }

  function formatNotifyDateTime(date = new Date()) {
    const pad = value => String(value).padStart(2, "0")
    const day = pad(date.getDate())
    const month = pad(date.getMonth() + 1)
    const year = String(date.getFullYear()).slice(-2)
    const hours = pad(date.getHours())
    const minutes = pad(date.getMinutes())
    const seconds = pad(date.getSeconds())
    return `${day}/${month}/${year} | ${hours}:${minutes}:${seconds}`
  }

  function formatNotifyHeader(title) {
    return `${title} | ${formatNotifyDateTime()}`
  }

  function normalizeProviderAlertKey(key) {
    return String(key || "").trim().toLowerCase()
  }

  function providerAlertKey(data) {
    if (data.limitKey) {
      return normalizeProviderAlertKey(data.limitKey)
    }

    return normalizeProviderAlertKey([
      data.network || "bitcoin-testnet4",
      data.provider || data.detail || "unknown"
    ].join(":"))
  }

  function reserveProviderLimitNotification(key) {
    const normalizedKey = normalizeProviderAlertKey(key)
    if (!normalizedKey) return false

    const current = Date.now()
    const until =
      current +
      Number(
        process.env.DATACENTER_PROVIDER_WINDOW_MS ||
        24 * 60 * 60 * 1000
      )

    stmtDeleteExpiredProviderNotificationLock.run(
      normalizedKey,
      current
    )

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
        return false
      }

      return false
    }

    return true
  }

  function getDailyTxNumber() {
    try {
      const row = db.prepare(`
        SELECT COUNT(*) as total
        FROM claim_logs
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      return Math.max(1, Number(row?.total || 0))
    } catch (_) {
      return "-"
    }
  }

  function formatTxFee(data, symbol) {
    const value =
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

  function formatRewardType(value) {
    const text = String(value || "normal")
    return text.charAt(0).toUpperCase() + text.slice(1)
  }

  /* =========================
  TX
  ========================= */
  function notifyTx(data) {
    const balanceLine = data.balance === undefined || data.balance === null || data.balance === ""
      ? ""
      : `\nBalance: ${Number(data.balance).toFixed(6)} ${network.symbol}`
    sendTG(
`${formatNotifyHeader(`✅ #${getDailyTxNumber()} | SUCCESS`)}

Network: ${safe(networkReportName())}
Amount: ${data.amount} ${network.symbol}
Transaction fee: ${formatTxFee(data, network.symbol)}
Reward: ${safe(formatRewardType(data.rewardType))}
Time: ${data.responseTime || 0}ms${balanceLine}

Wallet: ${safe(data.wallet)}
IP: ${safe(data.ip)}
Country: ${safe(formatCountryDisplay(data.country || data.intel?.country))}
City: ${safe(data.city || data.intel?.city)}
Provider: ${safe(data.datacenterProvider || providerName(data.intel || {
  org: data.provider,
  asn: data.asn
}))}
Browser: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[0][1]}
OS: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[1][1]}
Device: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[2][1]}
RPC: ${safe(data.rpc || getCurrentRpc())}

Explorer: ${network.explorer}/tx/${data.signature}`
    )
  }

  function notifyTxBroadcast(data) {
    sendTG(
`${formatNotifyHeader("📤 BROADCAST PENDING")}

Network: ${safe(networkReportName())}
Amount: ${data.amount} ${network.symbol}
Transaction fee: ${formatTxFee(data, network.symbol)}
Time: ${data.responseTime || 0}ms

Wallet: ${safe(data.wallet)}
IP: ${safe(data.ip)}
Country: ${safe(formatCountryDisplay(data.country))}
City: ${safe(data.city)}
Provider: ${safe(data.datacenterProvider || providerName(data.intel || {
  org: data.provider,
  asn: data.asn
}))}
RPC: ${safe(data.rpc || getCurrentRpc())}

Status: Broadcast accepted; waiting for block confirmation.
Explorer: ${network.explorer}/tx/${data.signature}`
    )
  }

  /* =========================
  LOW BALANCE
  ========================= */
  function notifyLowBalance(balance) {
    if (Number(balance) <= 0) return

    if (isCooldownActive(lastLowBalanceAlert, "main", LOW_BALANCE_COOLDOWN)) {
      return
    }

    sendTG(
`💰 BITCOIN TESTNET4 LOW BALANCE

Network: ${networkReportName()}
Balance: ${Number(balance).toFixed(4)} ${network.symbol}`
    )
  }

  /* =========================
  ERROR
  ========================= */
  function notifyError(err) {
    const msg = err?.message || "Unknown error"

    if (!isRpcError(err)) {
      console.error("[BITCOIN ERROR]", msg)
      return
    }

    if (isCooldownActive(lastRpcDownAlert, "error", RPC_ALERT_COOLDOWN)) {
      return
    }

    console.error("[RPC ERROR]", msg)

    sendTG(
`❌ BITCOIN RPC ERROR

Network: ${networkReportName()}
RPC: ${safe(getCurrentRpc())}
Error: ${msg}`
    )
  }

  /* =========================
  ABUSE
  ========================= */
  function notifyAbuse(ip, reason, count = "-") {
    const key = `${ip}:${reason}`

    if (isCooldownActive(lastAbuseAlert, key, ABUSE_COOLDOWN)) {
      return
    }

    sendTG(
`🚨 BITCOIN TESTNET4 ABUSE DETECTED

Network: ${networkReportName()}
IP: ${ip}
Type: ${reason}
Count: ${count}
Active Threat IP: ${activeThreatSize()}`
    )
  }

  /* =========================
  THREAT
  ========================= */
  function notifyThreat(data) {
    const key =
      data.limitKey
        ? `${data.type}:${data.limitKey}`
        : `${data.ip}:${data.type}`

    if (isCooldownActive(lastThreatAlert, key, THREAT_COOLDOWN)) {
      return
    }

    const rows = formatRows([
      ["Network", networkReportName()],
      ["IP", data.ip],
      ["Type", data.type],
      ["Detail", data.detail],
      ["Provider", data.provider],
      ["ASN", data.asn],
      ["Limit Key", data.limitKey],
      ["Country", formatCountryDisplay(data.country)],
      ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""],
      ["Active Threat IP", activeThreatSize() || ""]
    ])

    sendTG(
`⚠️ BITCOIN TESTNET4 THREAT DETECTED

${rows}`.trimEnd()
    )
  }

  /* =========================
  PROVIDER LIMIT
  ========================= */
  function notifyProviderLimit(data) {
    const key = providerAlertKey(data)

    if (!reserveProviderLimitNotification(key)) {
      return
    }

    const rows = formatRows([
      ["Network", networkReportName()],
      ["Provider", data.provider],
      ["Provider Org", data.providerOrg],
      ["ASN", data.asn],
      ["Limit Key", data.limitKey],
      ["IP", data.ip],
      ["Country", formatCountryDisplay(data.country)],
      ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""]
    ])

    sendTG(
`${formatNotifyHeader("🚫 BITCOIN TESTNET4 DATACENTER PROVIDER LIMIT")}

${rows}`.trimEnd()
    )
  }

  /* =========================
  RPC SWITCH
  ========================= */
  function notifyRpcSwitch(oldRpc, newRpc) {
    if (isCooldownActive(lastRpcSwitchAlert, "main", RPC_ALERT_COOLDOWN)) {
      return
    }

    sendTG(
`🔁 BITCOIN RPC SWITCHED

Old: ${oldRpc}
New: ${newRpc}`
    )
  }

  /* =========================
  SERVER ONLINE
  ========================= */
  function notifyServerOnline() {
    sendTG(
`${formatNotifyHeader("🟢 BITCOIN TESTNET4 MONITOR ONLINE")}

Telegram Active
RPC Monitor Active
Wallet Monitor Active
Threat Monitor Active
Provider Limit Monitor Active
Daily Report Active`
    )
  }

  /* =========================
  RPC HEALTH
  ========================= */
  async function checkRPCHealth() {
    try {
      const startedAt = Date.now()
      await checkProvider()
      const latency = Date.now() - startedAt

      rpcFailureCount = 0
      rpcSlowCount =
        latency > RPC_SLOW_MS
          ? rpcSlowCount + 1
          : 0

      if (
        rpcSlowCount >= RPC_SLOW_THRESHOLD &&
        !isCooldownActive(lastRpcSlowAlert, "main", RPC_ALERT_COOLDOWN)
      ) {
        sendTG(
`${formatNotifyHeader("⏱️ BITCOIN RPC SLOW")}

Network: ${networkReportName()}
RPC: ${safe(getCurrentRpc())}
Latency: ${latency}ms
Slow Count: ${rpcSlowCount}
Provider check: successful`
        )
      }
    } catch (err) {
      rpcFailureCount += 1

      if (rpcFailureCount < RPC_FAILURE_THRESHOLD) return

      notifyError(err)

      try {
        await refreshConnection()
      } catch (e) {
        console.error("[RPC REFRESH FAIL]", e.message)
      }
    }
  }

  /* =========================
  WALLET HEALTH
  ========================= */
  async function checkWalletHealth() {
    try {
      const btc = await getWalletBalanceBtc()

      if (btc < LOW_BALANCE_THRESHOLD) {
        notifyLowBalance(btc)
      }
    } catch (err) {
      notifyError(err)
    }
  }

  /* =========================
  DAILY REPORT
  ========================= */
  async function sendDailyReport() {
    try {
      const today = new Date().toISOString().slice(0, 10)

      function formatAmount(value) {
        return Number(value || 0)
          .toFixed(8)
          .replace(/\.?0+$/, "")
      }

      const tx = db.prepare(`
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
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const claims = Number(tx?.total || 0)
      const amount = Number(tx?.totalAmount || 0)
      const miniRewards = Number(tx?.miniRewards || 0)

      const avg = db.prepare(`
        SELECT AVG(response_time) as avg
        FROM claim_logs
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const uniqueWallets = db.prepare(`
        SELECT COUNT(DISTINCT wallet) as total
        FROM claim_logs
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const uniqueIPs = db.prepare(`
        SELECT COUNT(DISTINCT ip) as total
        FROM claim_logs
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const threats = db.prepare(`
        SELECT COUNT(*) as total
        FROM threat_logs
        WHERE DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const threatIPs = db.prepare(`
        SELECT COUNT(DISTINCT ip) as total
        FROM threat_logs
        WHERE DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
      `).get()

      const retention = db.prepare(`
        WITH today_wallets AS (
          SELECT DISTINCT wallet
          FROM claim_logs
          WHERE status = 'success'
          AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
              DATE('now', 'localtime')
        ),
        previous_wallets AS (
          SELECT DISTINCT wallet
          FROM claim_logs
          WHERE status = 'success'
          AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) >=
              DATE('now', 'localtime', '-30 days')
          AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) <
              DATE('now', 'localtime')
        )
        SELECT
          SUM(
            CASE
              WHEN previous_wallets.wallet IS NULL
              THEN 1
              ELSE 0
            END
          ) as newWallets,
          SUM(
            CASE
              WHEN previous_wallets.wallet IS NOT NULL
              THEN 1
              ELSE 0
            END
          ) as returningWallets
        FROM today_wallets
        LEFT JOIN previous_wallets
        ON previous_wallets.wallet = today_wallets.wallet
      `).get()

      const countryRows = db.prepare(`
        SELECT
          country,
          COUNT(*) as total
        FROM claim_logs
        WHERE status = 'success'
        AND country IS NOT NULL
        AND country != ''
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) =
            DATE('now', 'localtime')
        GROUP BY country
        ORDER BY total DESC
      `).all()

      const totalUniqueWallets = Number(uniqueWallets?.total || 0)
      const totalUniqueIPs = Number(uniqueIPs?.total || 0)
      const totalThreats = Number(threats?.total || 0)
      const totalThreatIPs = Number(threatIPs?.total || 0)
      const newWallets30d = Number(retention?.newWallets || 0)
      const returningWallets30d = Number(retention?.returningWallets || 0)
      const avgSpeed = Math.round(avg?.avg || 0)

      let report =
`${formatNotifyHeader("📊 BITCOIN TESTNET4 DAILY REPORT")}

🌍 SUMMARY

• Claims: ${claims} TX
• Unique IP: ${totalUniqueIPs}

• New (30 Days): ${newWallets30d}
• Returning (30 Days): ${returningWallets30d}

• Mini Reward: ${miniRewards} TX

• Threats: ${totalThreats}
• Threat IP: ${totalThreatIPs}
• Active Threat IP: ${activeThreatSize()}
`;

      if (claims > 0) {
        report +=
`
🏆 NETWORK ACTIVITY

1. ${networkReportName()}: ${claims} TX | ${formatAmount(amount)} ${network.symbol}
• Unique Wallet: ${totalUniqueWallets}
• Avg Speed: ${avgSpeed}ms
`;
      }

      if (miniRewards > 0) {
        report +=
`
⚠️ MINI REWARD

• ${networkReportName()}: ${miniRewards} TX
`;
      }

      if (countryRows.length) {
        report +=
`
🌎 COUNTRY ACTIVITY

`;

        countryRows.forEach((item, index) => {
          report +=
`${index + 1}. ${formatCountryDisplay(item.country)}: ${Number(item.total || 0)} TX\n`;
        })
      }

      const deviceReport = formatDeviceActivity(getDeviceActivity(db, { period: "daily" }))
      if (deviceReport) report += `\n${deviceReport}\n`

      await sendTG(report)
    } catch (err) {
      console.error("[REPORT ERROR]", err)
    }
  }

  async function sendMonthlyReport() {
    try {
      await sendTG(buildMonthlyReport(db, { title: `📊 ${networkReportName()} MONTHLY REPORT`, symbol: network.symbol, formatHeader: formatNotifyHeader, formatCountry: formatCountryDisplay }))
    } catch (err) { console.error("[MONTHLY REPORT ERROR]", err) }
  }
  function isLastDayOfMonth(date = new Date()) { return new Date(date.getFullYear(), date.getMonth(), date.getDate() + 1).getDate() === 1 }

  /* =========================
  CRON
  ========================= */
  cron.schedule("*/10 * * * *", async () => {
    await checkRPCHealth()
    await checkWalletHealth()
  })

  cron.schedule("59 23 * * *", async () => {
    await sendDailyReport()
  })
  cron.schedule("59 23 * * *", async () => { if (isLastDayOfMonth()) await sendMonthlyReport() })

  /* =========================
  EXPORT
  ========================= */
  return {
    notifyTx,
    notifyTxBroadcast,
    notifyLowBalance,
    notifyError,
    notifyAbuse,
    notifyThreat,
    notifyProviderLimit,
    notifyRpcSwitch,
    notifyServerOnline,
    sendDailyReport,
    sendMonthlyReport,
    checkRPCHealth,
    checkWalletHealth
  }
}
