const cron = require("node-cron")
const { formatDeviceInfo, getDeviceActivity, formatDeviceActivity } = require("../../../home/services/device")

const fetchFn =
  global.fetch ||
  ((...args) => import("node-fetch").then(({ default: fetch }) => fetch(...args)))

// This is deliberately the same operational monitor used by the Sui faucet.
// The chain adapter below uses Starknet's block number and ERC-20 balance calls.
module.exports = function createMonitor({
  db,
  network,
  getConnection,
  getCurrentRpc,
  refreshConnection,
  getTokenBalance,
  walletAddress,
  formatUnits,
  threatScores
}) {
  const lastLowBalanceAlert = {}
  const lastAbuseAlert = {}
  const lastRpcDownAlert = {}
  const lastRpcSlowAlert = {}
  const lastRpcSwitchAlert = {}
  const lastThreatAlert = {}
  let rpcFailureCount = 0
  let rpcSlowCount = 0

  const LOW_BALANCE_THRESHOLD = Number(process.env.LOW_BALANCE_ALERT || 0.01)
  const LOW_BALANCE_COOLDOWN = Number(process.env.LOW_BALANCE_COOLDOWN_MS || 60 * 60 * 1000)
  const ABUSE_COOLDOWN = Number(process.env.ABUSE_COOLDOWN_MS || 10 * 60 * 1000)
  const THREAT_COOLDOWN = Number(process.env.THREAT_COOLDOWN_MS || 5 * 60 * 1000)
  const RPC_ALERT_COOLDOWN = Number(process.env.RPC_ALERT_COOLDOWN_MS || 10 * 60 * 1000)
  const RPC_FAILURE_THRESHOLD = Number(process.env.RPC_FAILURE_THRESHOLD || 3)
  const RPC_SLOW_MS = Number(process.env.RPC_SLOW_MS || 15000)
  const RPC_SLOW_THRESHOLD = Number(process.env.RPC_SLOW_THRESHOLD || 3)
  const TG_TIMEOUT = Number(process.env.TG_TIMEOUT_MS || 10000)

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_claim_logs_status_created_wallet
    ON claim_logs(status, created_at, wallet);

    CREATE TABLE IF NOT EXISTS provider_notification_locks (
      key TEXT PRIMARY KEY,
      notify_until INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_provider_notification_locks_until
    ON provider_notification_locks(notify_until);
  `)

  const getProviderLock = db.prepare("SELECT * FROM provider_notification_locks WHERE key = ?")
  const deleteExpiredProviderLock = db.prepare("DELETE FROM provider_notification_locks WHERE key = ? AND notify_until <= ?")
  const reserveProviderLock = db.prepare(`
    INSERT OR IGNORE INTO provider_notification_locks(key, notify_until, created_at, updated_at)
    VALUES(?, ?, ?, ?)
  `)

  async function sendTG(message) {
    if (!process.env.TG_TOKEN || !process.env.TG_CHAT_ID) return
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), TG_TIMEOUT)
    try {
      const response = await fetchFn(`https://api.telegram.org/bot${process.env.TG_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: process.env.TG_CHAT_ID,
          text: message,
          disable_web_page_preview: true
        }),
        signal: controller.signal
      })
      if (!response.ok) throw new Error(`Telegram HTTP ${response.status}`)
    } catch (error) {
      console.error("[TG ERROR]", error.message)
    } finally {
      clearTimeout(timer)
    }
  }

  function safe(value, fallback = "-") {
    if (value === undefined || value === null || value === "") return fallback
    return typeof value === "object" ? JSON.stringify(value).slice(0, 700) : String(value)
  }

  function hasValue(value) {
    const text = String(value ?? "").trim().toLowerCase()
    return text && text !== "undefined" && text !== "null" && text !== "-"
  }

  function escapeRegExp(value = "") {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  }

  function providerName(intel) {
    if (!intel) return "Unknown"
    if (intel.datacenterProvider) return intel.datacenterProvider
    const asn = String(intel.asn || "").trim()
    const rawOrg = String(intel.provider || intel.org || "").trim()
    const org = asn ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim() : rawOrg
    if (org && asn) return `${asn} ${org}`
    return org || asn || "Unknown"
  }

  const countryDisplayNames =
    typeof Intl !== "undefined" && Intl.DisplayNames
      ? new Intl.DisplayNames(["en"], { type: "region" })
      : null

  function formatCountryDisplay(value = "") {
    const text = String(value || "").trim()
    const code = text.toUpperCase()
    if (!/^[A-Z]{2}$/.test(code) || !countryDisplayNames) return text
    try { return countryDisplayNames.of(code) || text } catch (_) { return text }
  }

  function formatRows(rows) {
    return rows.filter(([, value]) => hasValue(value)).map(([label, value]) => `${label}: ${safe(value)}`).join("\n")
  }

  function cooldown(cache, key, ttl) {
    const current = Date.now()
    if (cache[key] && current - cache[key] < ttl) return true
    cache[key] = current
    return false
  }

  function reportName() {
    return network.reportName || network.shortName || network.name || network.slug || "Starknet"
  }

  function providerAlertKey(data) {
    return String(
      data.limitKey || `${data.network || network.slug || "starknet"}:${data.provider || data.detail || "unknown"}`
    ).trim().toLowerCase()
  }

  function formatDate(date = new Date()) {
    const pad = value => String(value).padStart(2, "0")
    return `${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${String(date.getFullYear()).slice(-2)} | ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  }

  function header(title) { return `${title} | ${formatDate()}` }
  function activeThreatSize() { return threatScores?.size || 0 }

  function isRpcError(error) {
    const message = String(error?.message || "").toLowerCase()
    // JSON-RPC wraps Starknet execution failures in an "RPC:" message.
    // Do not misreport deterministic account/transaction rejections as an
    // unhealthy RPC endpoint.
    if (message.includes("account validation failed") ||
        message.includes("invalid signature") ||
        message.includes("validate entry point panicked") ||
        message.includes("transaction execution error")) {
      return false
    }
    return ["timeout", "network", "socket", "429", "503", "fetch", "rpc", "provider", "block"].some(item => message.includes(item))
  }

  function reserveProviderLimitNotification(value) {
    const key = String(value || "").trim().toLowerCase()
    if (!key) return false
    const current = Date.now()
    const until = current + Number(process.env.DATACENTER_PROVIDER_WINDOW_MS || 24 * 60 * 60 * 1000)
    deleteExpiredProviderLock.run(key, current)
    if (reserveProviderLock.run(key, until, current, current).changes === 1) return true
    const row = getProviderLock.get(key)
    return !row || current >= Number(row.notify_until || 0)
  }

  function getDailyTxNumber() {
    try {
      return Math.max(1, Number(db.prepare(`
        SELECT COUNT(*) AS total FROM claim_logs
        WHERE status = 'success'
        AND DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) = DATE('now', 'localtime')
      `).get()?.total || 0))
    } catch (_) { return "-" }
  }

  function formatGasFee(data, symbol) {
    const value = data.gasFee ?? data.gas_fee ?? data.txFee ?? data.fee ?? data.transactionFee
    if (value === undefined || value === null || value === "") return "-"
    const text = String(value)
    return text.includes(" ") ? text : `${text} ${symbol}`
  }

  function notifyTx(data) {
    sendTG(`${header(`✅ #${getDailyTxNumber()} | SUCCESS`)}

Network: ${safe(reportName())}
Amount: ${safe(data.amount)} ${network.symbol}
Gas fee: ${formatGasFee(data, network.symbol)}
Reward: ${safe(data.rewardType || "normal")}
Time: ${Number(data.responseTime || 0)}ms
Balance: ${Number(data.balance || 0).toFixed(6)} ${network.symbol}

Wallet: ${safe(data.wallet)}
IP: ${safe(data.ip)}
Country: ${safe(formatCountryDisplay(data.country || data.intel?.country))}
City: ${safe(data.city || data.intel?.city)}
Provider: ${safe(data.datacenterProvider || providerName(data.intel || { org: data.provider, asn: data.asn }))}
Browser: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[0][1]}
OS: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[1][1]}
Device: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[2][1]}
RPC: ${safe(data.rpc || getCurrentRpc())}

Explorer: ${network.explorer}/tx/${safe(data.signature)}`)
  }

  function notifyLowBalance(balance) {
    if (Number(balance) <= 0 || cooldown(lastLowBalanceAlert, "main", LOW_BALANCE_COOLDOWN)) return
    sendTG(`💰 STARKNET LOW BALANCE

Network: ${reportName()}
Balance: ${Number(balance).toFixed(4)} ${network.symbol}`)
  }

  function notifyError(error) {
    const message = error?.message || "Unknown error"
    if (!isRpcError(error)) {
      console.error("[STARKNET ERROR]", message)
      return
    }
    if (cooldown(lastRpcDownAlert, "error", RPC_ALERT_COOLDOWN)) return
    console.error("[RPC ERROR]", message)
    sendTG(`❌ STARKNET RPC ERROR

Network: ${reportName()}
RPC: ${safe(getCurrentRpc())}
Error: ${message}`)
  }

  function notifyAbuse(ip, reason, count = "-") {
    if (cooldown(lastAbuseAlert, `${ip}:${reason}`, ABUSE_COOLDOWN)) return
    sendTG(`🚨 STARKNET ABUSE DETECTED

Network: ${reportName()}
IP: ${safe(ip)}
Type: ${safe(reason)}
Count: ${safe(count)}
Active Threat IP: ${activeThreatSize()}`)
  }

  function notifyThreat(data) {
    const key = data.limitKey ? `${data.type}:${data.limitKey}` : `${data.ip}:${data.type}`
    if (cooldown(lastThreatAlert, key, THREAT_COOLDOWN)) return
    const rows = formatRows([
      ["Network", reportName()], ["IP", data.ip], ["Type", data.type], ["Detail", data.detail],
      ["Provider", data.provider], ["ASN", data.asn], ["Limit Key", data.limitKey],
      ["Country", formatCountryDisplay(data.country)], ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""],
      ["Active Threat IP", activeThreatSize() || ""]
    ])
    sendTG(`⚠️ STARKNET THREAT DETECTED

${rows}`.trimEnd())
  }

  function notifyProviderLimit(data) {
    const key = providerAlertKey(data)
    if (!reserveProviderLimitNotification(key)) return
    const rows = formatRows([
      ["Network", reportName()], ["Provider", data.provider], ["Provider Org", data.providerOrg],
      ["ASN", data.asn], ["Limit Key", data.limitKey], ["IP", data.ip],
      ["Country", formatCountryDisplay(data.country)], ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""]
    ])
    sendTG(`${header("🚫 STARKNET DATACENTER PROVIDER LIMIT")}

${rows}`.trimEnd())
  }

  function notifyRpcSwitch(oldRpc, newRpc) {
    if (cooldown(lastRpcSwitchAlert, "main", RPC_ALERT_COOLDOWN)) return
    sendTG(`🔁 STARKNET RPC SWITCHED

Old: ${safe(oldRpc)}
New: ${safe(newRpc)}`)
  }

  function notifyServerOnline() {
    sendTG(`${header("🟢 STARKNET MONITOR ONLINE")}

Telegram Active
RPC Monitor Active
Wallet Monitor Active
Threat Monitor Active
Provider Limit Monitor Active
Daily Report Active
Monthly Report Active`)
  }

  async function checkRPCHealth() {
    try {
      const startedAt = Date.now()
      const block = await getConnection().getBlockNumber()
      const latency = Date.now() - startedAt
      rpcFailureCount = 0
      rpcSlowCount = latency > RPC_SLOW_MS ? rpcSlowCount + 1 : 0
      if (rpcSlowCount >= RPC_SLOW_THRESHOLD && !cooldown(lastRpcSlowAlert, "main", RPC_ALERT_COOLDOWN)) {
        sendTG(`${header("⏱️ STARKNET RPC SLOW")}

Network: ${reportName()}
RPC: ${safe(getCurrentRpc())}
Latency: ${latency}ms
Slow Count: ${rpcSlowCount}
Block: ${safe(block)}`)
      }
    } catch (error) {
      rpcFailureCount += 1
      if (rpcFailureCount < RPC_FAILURE_THRESHOLD) return
      notifyError(error)
      try { await refreshConnection() } catch (refreshError) { console.error("[RPC REFRESH FAIL]", refreshError.message) }
    }
  }

  async function checkWalletHealth() {
    try {
      const rawBalance = await getTokenBalance(walletAddress)
      const balance = Number(formatUnits(rawBalance, network.decimals))
      if (balance < LOW_BALANCE_THRESHOLD) notifyLowBalance(balance)
    } catch (error) { notifyError(error) }
  }

  function todayWhere() {
    return "DATE(datetime(created_at / 1000, 'unixepoch', 'localtime')) = DATE('now', 'localtime')"
  }

  async function sendDailyReport() {
    try {
      const tx = db.prepare(`
        SELECT COUNT(*) AS total, COALESCE(SUM(CAST(amount AS REAL)), 0) AS totalAmount,
          SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END) AS miniRewards
        FROM claim_logs WHERE status = 'success' AND ${todayWhere()}
      `).get()
      const avg = db.prepare(`SELECT AVG(response_time) AS average FROM claim_logs WHERE status = 'success' AND ${todayWhere()}`).get()
      const wallets = db.prepare(`SELECT COUNT(DISTINCT wallet) AS total FROM claim_logs WHERE status = 'success' AND ${todayWhere()}`).get()
      const ips = db.prepare(`SELECT COUNT(DISTINCT ip) AS total FROM claim_logs WHERE status = 'success' AND ${todayWhere()}`).get()
      const threats = db.prepare(`SELECT COUNT(*) AS total FROM threat_logs WHERE ${todayWhere()}`).get()
      const threatIPs = db.prepare(`SELECT COUNT(DISTINCT ip) AS total FROM threat_logs WHERE ${todayWhere()}`).get()
      const retention = db.prepare(`
        WITH today_wallets AS (SELECT DISTINCT wallet FROM claim_logs WHERE status = 'success' AND ${todayWhere()}),
        previous_wallets AS (SELECT DISTINCT wallet FROM claim_logs WHERE status = 'success' AND created_at < strftime('%s', 'now', 'localtime', 'start of day') * 1000 AND created_at >= strftime('%s', 'now', 'localtime', '-30 days') * 1000)
        SELECT SUM(CASE WHEN previous_wallets.wallet IS NULL THEN 1 ELSE 0 END) AS newWallets,
               SUM(CASE WHEN previous_wallets.wallet IS NOT NULL THEN 1 ELSE 0 END) AS returningWallets
        FROM today_wallets LEFT JOIN previous_wallets ON previous_wallets.wallet = today_wallets.wallet
      `).get()
      const countries = db.prepare(`
        SELECT country, COUNT(*) AS total FROM claim_logs
        WHERE status = 'success' AND country IS NOT NULL AND country != '' AND ${todayWhere()}
        GROUP BY country ORDER BY total DESC
      `).all()
      const count = Number(tx?.total || 0)
      const amount = Number(tx?.totalAmount || 0).toFixed(8).replace(/\.?0+$/, "") || "0"
      const miniRewards = Number(tx?.miniRewards || 0)
      const deviceReport = formatDeviceActivity(getDeviceActivity(db, { period: "daily" }))

      await sendTG(`${header("📊 STARKNET DAILY REPORT")}

🌍 SUMMARY

• Claims: ${count} TX
• Unique IP: ${Number(ips?.total || 0)}
• New (30 Days): ${Number(retention?.newWallets || 0)}
• Returning (30 Days): ${Number(retention?.returningWallets || 0)}
• Mini Reward: ${miniRewards} TX
• Threats: ${Number(threats?.total || 0)}
• Threat IP: ${Number(threatIPs?.total || 0)}
• Active Threat IP: ${activeThreatSize()}

🏆 NETWORK ACTIVITY

1. ${reportName()}: ${count} TX | ${amount} ${network.symbol}
• Unique Wallet: ${Number(wallets?.total || 0)}
• Avg Speed: ${Math.round(Number(avg?.average || 0))}ms${miniRewards > 0 ? `

⚠️ MINI REWARD

• ${reportName()}: ${miniRewards} TX` : ""}${countries.length ? `

🌎 COUNTRY ACTIVITY

${countries.map((item, index) => `${index + 1}. ${formatCountryDisplay(item.country)}: ${Number(item.total || 0)} TX`).join("\n")}` : ""}${deviceReport ? `\n\n${deviceReport}` : ""}`)
    } catch (error) { console.error("[REPORT ERROR]", error.message) }
  }

  function getMonthlyReportWindow(date = new Date()) {
    const year = date.getFullYear()
    const month = date.getMonth()
    return {
      start: new Date(year, month, 1).getTime(),
      end: new Date(year, month + 1, 1).getTime(),
      label: new Intl.DateTimeFormat("en-US", { month: "long", year: "numeric" }).format(date)
    }
  }

  function isLastDayOfMonth(date = new Date()) {
    return new Date(date.getFullYear(), date.getMonth(), date.getDate() + 1).getDate() === 1
  }

  async function sendMonthlyReport() {
    try {
      const { start, end, label } = getMonthlyReportWindow()
      const summary = db.prepare(`
        SELECT COUNT(*) AS totalClaims,
          COALESCE(SUM(CAST(amount AS REAL)), 0) AS totalAmount,
          COUNT(DISTINCT wallet) AS uniqueWallets,
          COUNT(DISTINCT ip) AS uniqueIPs,
          SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END) AS miniRewards,
          AVG(response_time) AS avgLatency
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
      const formatAmount = value => Number(value || 0).toFixed(8).replace(/\.?0+$/, "") || "0"
      const report = [
        header("📊 STARKNET MONTHLY REPORT"),
        "",
        `Period: ${label}`,
        "",
        "🌍 SUMMARY",
        "",
        `• Claims: ${Number(summary?.totalClaims || 0).toLocaleString("en-US")} TX`,
        `• Total Sent: ${formatAmount(summary?.totalAmount)} ${network.symbol}`,
        `• Unique Wallets: ${Number(summary?.uniqueWallets || 0).toLocaleString("en-US")}`,
        `• Unique IP: ${Number(summary?.uniqueIPs || 0).toLocaleString("en-US")}`,
        `• Mini Reward: ${Number(summary?.miniRewards || 0).toLocaleString("en-US")} TX`,
        `• Avg Speed: ${Math.round(Number(summary?.avgLatency || 0))}ms`,
        "",
        "🚨 THREATS",
        "",
        `• Threats: ${Number(threats?.total || 0).toLocaleString("en-US")}`,
        `• Threat IP: ${Number(threats?.uniqueIPs || 0).toLocaleString("en-US")}`
      ]
      if (countries.length) {
        report.push("", "🌎 COUNTRY ACTIVITY", "")
        countries.forEach((item, index) => {
          report.push(`${index + 1}. ${formatCountryDisplay(item.country)}: ${Number(item.claims || 0).toLocaleString("en-US")} TX`)
        })
      }
      const deviceReport = formatDeviceActivity(getDeviceActivity(db, { start, end }))
      if (deviceReport) report.push("", deviceReport)
      await sendTG(report.join("\n"))
    } catch (error) { console.error("[MONTHLY REPORT ERROR]", error.message) }
  }

  cron.schedule("*/10 * * * *", async () => {
    await checkRPCHealth()
    await checkWalletHealth()
  })
  cron.schedule("59 23 * * *", async () => {
    await sendDailyReport()
  })
  cron.schedule("59 23 * * *", async () => {
    if (isLastDayOfMonth()) await sendMonthlyReport()
  })

  return {
    notifyTx, notifyLowBalance, notifyError, notifyAbuse, notifyThreat,
    notifyProviderLimit, notifyRpcSwitch, notifyServerOnline,
    sendDailyReport, sendMonthlyReport, checkRPCHealth, checkWalletHealth
  }
}
