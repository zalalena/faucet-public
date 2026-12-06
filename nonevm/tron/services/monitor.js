const cron = require("node-cron")
const { formatDeviceInfo, getDeviceActivity, formatDeviceActivity } = require("../../../home/services/device")

const SUN_PER_TRX = 1_000_000

module.exports = function createMonitor({
  db,
  networks,
  getConnection,
  getCurrentRpc,
  refreshConnection,
  getWalletAddress,
  threatScores
}) {
  const lastLowBalanceAlert = {}
  const lastAbuseAlert = {}
  const lastRpcDownAlert = {}
  const lastRpcSlowAlert = {}
  const lastRpcSwitchAlert = {}
  const lastThreatAlert = {}
  const rpcFailures = new Map()
  const rpcSlows = new Map()

  const LOW_BALANCE_THRESHOLD = Number(process.env.LOW_BALANCE_ALERT || 100)
  const LOW_BALANCE_COOLDOWN = Number(process.env.LOW_BALANCE_COOLDOWN_MS || 15 * 60 * 1000)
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
    CREATE INDEX IF NOT EXISTS idx_claim_logs_network_status_created
    ON claim_logs(network, status, created_at);
    CREATE INDEX IF NOT EXISTS idx_claim_logs_country_created
    ON claim_logs(country, created_at);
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

  function getNetwork(value) {
    return networks[String(value || "shasta").toLowerCase()] || networks.shasta
  }

  function safe(value, fallback = "-") {
    if (value === undefined || value === null || value === "") return fallback
    return typeof value === "object" ? JSON.stringify(value).slice(0, 700) : String(value)
  }

  function hasValue(value) {
    return value !== undefined && value !== null && String(value).trim() && !["undefined", "null", "-"].includes(String(value).trim().toLowerCase())
  }

  function rows(items) {
    return items.filter(([, value]) => hasValue(value)).map(([label, value]) => `${label}: ${safe(value)}`).join("\n")
  }

  function cooldown(cache, key, ttl) {
    const current = Date.now()
    if (cache[key] && current - cache[key] < ttl) return true
    cache[key] = current
    return false
  }

  function formatDateTime(date = new Date()) {
    const pad = value => String(value).padStart(2, "0")
    return `${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${String(date.getFullYear()).slice(-2)} | ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  }

  function header(title) {
    return `${title} | ${formatDateTime()}`
  }

  function formatAmount(value) {
    return Number(value || 0).toFixed(8).replace(/\.?0+$/, "")
  }

  function activeThreatSize() {
    return threatScores?.size || 0
  }

  function country(value = "") {
    const code = String(value).trim().toUpperCase()
    if (!/^[A-Z]{2}$/.test(code) || !Intl.DisplayNames) return String(value || "")
    try { return new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code } catch (_) { return code }
  }

  function isRpcError(error) {
    const text = String(error?.message || "").toLowerCase()
    return ["timeout", "network", "socket", "429", "503", "fetch", "gateway", "econnreset", "etimedout", "failed to get"].some(item => text.includes(item))
  }

  async function sendTG(message) {
    if (!process.env.TG_TOKEN || !process.env.TG_CHAT_ID) return
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), TG_TIMEOUT)
    try {
      const response = await fetch(`https://api.telegram.org/bot${process.env.TG_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: process.env.TG_CHAT_ID, text: message, disable_web_page_preview: true }),
        signal: controller.signal
      })
      if (!response.ok) throw new Error(`Telegram HTTP ${response.status}`)
    } catch (error) {
      console.error("[TRON TG ERROR]", error.message)
    } finally {
      clearTimeout(timer)
    }
  }

  function reserveProviderLimitNotification(data) {
    const network = getNetwork(data.network)
    const key = String(data.limitKey || `${network.slug}:${data.provider || "unknown"}`).toLowerCase()
    const current = Date.now()
    const until = current + Number(process.env.DATACENTER_PROVIDER_WINDOW_MS || 24 * 60 * 60 * 1000)
    deleteExpiredProviderLock.run(key, current)
    if (reserveProviderLock.run(key, until, current, current).changes === 1) return true
    const existing = getProviderLock.get(key)
    return !existing || current >= Number(existing.notify_until || 0)
  }

  function notifyTx(data) {
    const network = getNetwork(data.network)
    const count = db.prepare(`SELECT COUNT(*) AS total FROM claim_logs WHERE network = ? AND status = 'success' AND DATE(created_at / 1000, 'unixepoch', 'localtime') = DATE('now', 'localtime')`).get(network.slug)
    return sendTG(
`${header(`✅ #${Math.max(1, Number(count?.total || 0))} | TRON CLAIM`) }

Network: ${network.reportName}
Amount: ${formatAmount(data.amount)} ${network.symbol}
Gas fee: ${data.gasFee ? `${data.gasFee} ${network.symbol}` : "-"}
Reward: ${safe(data.rewardType || "normal")}
Time: ${Number(data.responseTime || 0)}ms
Balance: ${Number(data.balance || 0).toFixed(6)} ${network.symbol}

Wallet: ${safe(data.wallet)}
IP: ${safe(data.ip)}
Country: ${country(data.country || data.intel?.country)}
City: ${safe(data.city || data.intel?.city)}
Provider: ${safe(data.datacenterProvider || data.intel?.datacenterProvider || data.intel?.org)}
Browser: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[0][1]}
OS: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[1][1]}
Device: ${formatDeviceInfo({ userAgent: data.userAgent, clientHints: data.clientHints })[2][1]}
RPC: ${safe(data.rpc || getCurrentRpc(network))}

Explorer: ${network.explorer}/#/transaction/${safe(data.signature)}`
    )
  }

  function notifyLowBalance(balance, networkSlug = "shasta") {
    const network = getNetwork(networkSlug)
    if (cooldown(lastLowBalanceAlert, network.slug, LOW_BALANCE_COOLDOWN)) return
    return sendTG(`💰 TRON LOW BALANCE\n\nNetwork: ${network.reportName}\nBalance: ${Number(balance).toFixed(4)} ${network.symbol}`)
  }

  function notifyError(error, networkSlug = "shasta") {
    if (!isRpcError(error)) {
      console.error("[TRON ERROR]", error?.message || error)
      return
    }
    const network = getNetwork(networkSlug)
    if (cooldown(lastRpcDownAlert, network.slug, RPC_ALERT_COOLDOWN)) return
    return sendTG(`❌ TRON RPC ERROR\n\nNetwork: ${network.reportName}\nRPC: ${safe(getCurrentRpc(network))}\nError: ${safe(error?.message || error)}`)
  }

  function notifyAbuse(ip, reason, count = "-", networkSlug = "shasta") {
    const network = getNetwork(networkSlug)
    const key = `${network.slug}:${ip}:${reason}`
    if (cooldown(lastAbuseAlert, key, ABUSE_COOLDOWN)) return
    return sendTG(`🚨 TRON ABUSE DETECTED\n\nNetwork: ${network.reportName}\nIP: ${safe(ip)}\nType: ${safe(reason)}\nCount: ${safe(count)}\nActive Threat IP: ${activeThreatSize()}`)
  }

  function notifyThreat(data = {}) {
    const network = getNetwork(data.network)
    const key = data.limitKey ? `${network.slug}:${data.type}:${data.limitKey}` : `${network.slug}:${data.ip}:${data.type}`
    if (cooldown(lastThreatAlert, key, THREAT_COOLDOWN)) return
    return sendTG(`${header("⚠️ TRON THREAT DETECTED")}\n\n${rows([
      ["Network", network.reportName], ["IP", data.ip], ["Type", data.type], ["Detail", data.detail],
      ["Provider", data.provider], ["ASN", data.asn], ["Limit Key", data.limitKey],
      ["Country", country(data.country)], ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""],
      ["Active Threat IP", activeThreatSize() || ""]
    ])}`)
  }

  function notifyProviderLimit(data = {}) {
    if (!reserveProviderLimitNotification(data)) return
    const network = getNetwork(data.network)
    return sendTG(`${header("🚫 TRON DATACENTER PROVIDER LIMIT")}\n\n${rows([
      ["Network", network.reportName], ["Provider", data.provider], ["Provider Org", data.providerOrg],
      ["ASN", data.asn], ["Limit Key", data.limitKey], ["IP", data.ip],
      ["Country", country(data.country)], ["City", data.city],
      ["Request", data.requestCount && data.limit ? `${data.requestCount} / ${data.limit}` : ""]
    ])}`)
  }

  function notifyRpcSwitch(oldRpc, newRpc, networkSlug = "shasta") {
    const network = getNetwork(networkSlug)
    if (cooldown(lastRpcSwitchAlert, network.slug, RPC_ALERT_COOLDOWN)) return
    return sendTG(`🔁 TRON RPC SWITCHED\n\nNetwork: ${network.reportName}\nOld: ${safe(oldRpc)}\nNew: ${safe(newRpc)}`)
  }

  function notifyServerOnline() {
    return sendTG(`${header("🟢 TRON MONITOR ONLINE")}\n\nTelegram Active\nRPC Monitor Active\nWallet Monitor Active\nThreat Monitor Active\nProvider Limit Monitor Active\nDaily & Monthly Report Active\nNetworks: ${Object.values(networks).filter(item => item.enable === 1).map(item => item.reportName).join(", ")}`)
  }

  async function checkRPCHealthFor(network) {
    if (network.enable !== 1) return
    try {
      const startedAt = Date.now()
      const block = await getConnection(network).trx.getCurrentBlock()
      const latency = Date.now() - startedAt
      rpcFailures.set(network.slug, 0)
      const slowCount = latency > RPC_SLOW_MS ? Number(rpcSlows.get(network.slug) || 0) + 1 : 0
      rpcSlows.set(network.slug, slowCount)
      if (slowCount >= RPC_SLOW_THRESHOLD && !cooldown(lastRpcSlowAlert, network.slug, RPC_ALERT_COOLDOWN)) {
        await sendTG(`${header("⏱️ TRON RPC SLOW")}\n\nNetwork: ${network.reportName}\nRPC: ${safe(getCurrentRpc(network))}\nLatency: ${latency}ms\nSlow Count: ${slowCount}\nBlock: ${safe(block?.block_header?.raw_data?.number)}`)
      }
    } catch (error) {
      const failures = Number(rpcFailures.get(network.slug) || 0) + 1
      rpcFailures.set(network.slug, failures)
      if (failures >= RPC_FAILURE_THRESHOLD) notifyError(error, network.slug)
      try { await refreshConnection(network) } catch (refreshError) { console.error("[TRON RPC REFRESH FAIL]", network.slug, refreshError.message) }
    }
  }

  async function checkWalletHealthFor(network) {
    if (network.enable !== 1) return
    try {
      const balance = await getConnection(network).trx.getBalance(getWalletAddress(network))
      const trx = Number(balance || 0) / SUN_PER_TRX
      if (trx < LOW_BALANCE_THRESHOLD) notifyLowBalance(trx, network.slug)
    } catch (error) {
      notifyError(error, network.slug)
    }
  }

  async function checkRPCHealth() {
    await Promise.all(Object.values(networks).map(checkRPCHealthFor))
  }

  async function checkWalletHealth() {
    await Promise.all(Object.values(networks).map(checkWalletHealthFor))
  }

  function reportWindow(start, end) {
    const perNetwork = db.prepare(`
      SELECT network, COUNT(*) AS claims, COALESCE(SUM(amount), 0) AS amount,
        COUNT(DISTINCT wallet) AS wallets, COUNT(DISTINCT ip) AS ips,
        COALESCE(SUM(CASE WHEN reward_type = 'suspicious-mini' THEN 1 ELSE 0 END), 0) AS miniRewards,
        COALESCE(AVG(response_time), 0) AS latency
      FROM claim_logs WHERE status = 'success' AND created_at >= ? AND created_at < ? GROUP BY network
    `).all(start, end)
    const threats = db.prepare("SELECT COUNT(*) AS total, COUNT(DISTINCT ip) AS ips FROM threat_logs WHERE created_at >= ? AND created_at < ?").get(start, end)
    const countries = db.prepare(`SELECT country, COUNT(*) AS claims FROM claim_logs WHERE status = 'success' AND country IS NOT NULL AND country != '' AND created_at >= ? AND created_at < ? GROUP BY country ORDER BY claims DESC LIMIT 10`).all(start, end)
    return { perNetwork, threats, countries }
  }

  function retentionWindow(start, end) {
    return db.prepare(`
      WITH current_wallets AS (SELECT DISTINCT network, wallet FROM claim_logs WHERE status = 'success' AND created_at >= ? AND created_at < ?),
      prior_wallets AS (SELECT DISTINCT network, wallet FROM claim_logs WHERE status = 'success' AND created_at >= ? AND created_at < ?)
      SELECT SUM(CASE WHEN p.wallet IS NULL THEN 1 ELSE 0 END) AS newWallets,
        SUM(CASE WHEN p.wallet IS NOT NULL THEN 1 ELSE 0 END) AS returningWallets
      FROM current_wallets c LEFT JOIN prior_wallets p ON p.network = c.network AND p.wallet = c.wallet
    `).get(start, end, start - 30 * 24 * 60 * 60 * 1000, start)
  }

  async function sendReport(kind, start, end, label) {
    try {
      const { perNetwork, threats, countries } = reportWindow(start, end)
      const retention = retentionWindow(start, end)
      const claims = perNetwork.reduce((total, row) => total + Number(row.claims || 0), 0)
      const wallets = perNetwork.reduce((total, row) => total + Number(row.wallets || 0), 0)
      const ips = perNetwork.reduce((total, row) => total + Number(row.ips || 0), 0)
      const minis = perNetwork.reduce((total, row) => total + Number(row.miniRewards || 0), 0)
      const lines = [header(`📊 TRON ${kind} REPORT`), "", label ? `Period: ${label}` : "", "", "🌍 SUMMARY", "", `• Claims: ${claims.toLocaleString("en-US")} TX`, `• Unique Wallets: ${wallets.toLocaleString("en-US")}`, `• Unique IP: ${ips.toLocaleString("en-US")}`, `• New (30 Days): ${Number(retention?.newWallets || 0).toLocaleString("en-US")}`, `• Returning (30 Days): ${Number(retention?.returningWallets || 0).toLocaleString("en-US")}`, `• Mini Reward: ${minis.toLocaleString("en-US")} TX`, `• Threats: ${Number(threats?.total || 0).toLocaleString("en-US")}`, `• Threat IP: ${Number(threats?.ips || 0).toLocaleString("en-US")}`, `• Active Threat IP: ${activeThreatSize()}`]
      if (perNetwork.length) {
        lines.push("", "🏆 NETWORK ACTIVITY", "")
        perNetwork.forEach((row, index) => {
          const network = getNetwork(row.network)
          lines.push(`${index + 1}. ${network.reportName}: ${Number(row.claims || 0).toLocaleString("en-US")} TX | ${formatAmount(row.amount)} ${network.symbol}`, `• Unique Wallet: ${Number(row.wallets || 0).toLocaleString("en-US")} | Unique IP: ${Number(row.ips || 0).toLocaleString("en-US")} | Avg Speed: ${Math.round(row.latency || 0)}ms`)
        })
      }
      if (countries.length) {
        lines.push("", "🌎 COUNTRY ACTIVITY", "")
        countries.forEach((row, index) => lines.push(`${index + 1}. ${country(row.country)}: ${Number(row.claims || 0).toLocaleString("en-US")} TX`))
      }
      const deviceReport = formatDeviceActivity(getDeviceActivity(db, { start, end }))
      if (deviceReport) lines.push("", deviceReport)
      await sendTG(lines.filter(Boolean).join("\n"))
    } catch (error) {
      console.error(`[TRON ${kind} REPORT ERROR]`, error.message)
    }
  }

  async function sendDailyReport() {
    const end = Date.now()
    const start = new Date().setHours(0, 0, 0, 0)
    return sendReport("DAILY", start, end)
  }

  function monthlyWindow(date = new Date()) {
    const startDate = new Date(date.getFullYear(), date.getMonth(), 1)
    const endDate = new Date(date.getFullYear(), date.getMonth() + 1, 1)
    return { start: startDate.getTime(), end: endDate.getTime(), label: new Intl.DateTimeFormat("en-US", { month: "long", year: "numeric" }).format(date) }
  }

  async function sendMonthlyReport() {
    const { start, end, label } = monthlyWindow()
    return sendReport("MONTHLY", start, end, label)
  }

  function isLastDayOfMonth(date = new Date()) {
    return new Date(date.getFullYear(), date.getMonth(), date.getDate() + 1).getDate() === 1
  }

  cron.schedule("*/10 * * * *", async () => {
    await checkRPCHealth()
    await checkWalletHealth()
  })
  cron.schedule("59 23 * * *", sendDailyReport)
  cron.schedule("59 23 * * *", async () => { if (isLastDayOfMonth()) await sendMonthlyReport() })

  return { notifyTx, notifyLowBalance, notifyError, notifyAbuse, notifyThreat, notifyProviderLimit, notifyRpcSwitch, notifyServerOnline, sendDailyReport, sendMonthlyReport, checkRPCHealth, checkWalletHealth }
}
