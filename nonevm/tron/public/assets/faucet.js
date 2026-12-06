let claimToken = ""
let isProcessing = false
let countdownTimer = null
let statsData = { claims: 0, amount: 0 }

const faucetConfig = { network: "shasta", symbol: "TRX", amount: "", explorer: "https://shasta.tronscan.org" }
const RESPONSE_MESSAGES = {
  INVALID_ADDRESS: "Invalid TRON address. Start with T.", CAPTCHA_REQUIRED: "Complete captcha verification",
  VERIFY_AGAIN: "Please verify again.", NETWORK_DISABLED: "This network is temporarily unavailable.",
  TOO_MANY_REQUESTS: "Too many requests. Please wait a moment.", MULTI_WALLET: "Too many requests from this network. Please try again later.",
  DAILY_LIMIT: "Daily request limit reached.", WALLET_LIMIT: "Daily wallet limit reached.", COOLDOWN: "Next claim available in:",
  ADDRESS_LOCK: "Your previous request is still processing.", PROVIDER_LIMIT: "Request temporarily limited.", DATACENTER_DISABLED: "Please use a regular internet connection to access this faucet.", FAUCET_BUSY: "Faucet is busy. Please try again in a moment.",
  SUCCESS: "Transaction sent successfully", UNKNOWN_ERROR: "Request could not be completed. Please try again.",
  STATUS_LOAD_FAILED: "Unable to load faucet status.", STATUS_UNAVAILABLE: "Faucet status unavailable", PROCESSING: "Processing your claim...",
  NETWORK_CONNECTION_FAILED: "Network connection failed. Please try again.", VIEW_EXPLORER: "View on Explorer", CLAIM_ACTION: "Claim", SENDING: "Sending", ONLINE: "Online", OFFLINE: "Offline", AVG_RESPONSE: "Avg. Response Time:", CLAIMS: "Claims", DISTRIBUTED: "Distributed"
}

function setClaimToken(token) { claimToken = token }

function escapeHTML(value) {
  return String(value || "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#039;")
}
function message(code) { return RESPONSE_MESSAGES[code] || RESPONSE_MESSAGES.UNKNOWN_ERROR }
function responseCode(data, fallback = "UNKNOWN_ERROR") { return data?.code || data?.error || fallback }
function renderMessage(code, className = "error") { return `<span class="${className}">${escapeHTML(message(code))}</span>` }

function selectedNetwork() { return document.querySelector('input[name="network"]:checked')?.value || "shasta" }
function endpoint(path) { return `${path}?network=${encodeURIComponent(selectedNetwork())}` }

function setButtonText() {
  const button = document.getElementById("btn")
  if (button) button.innerText = `${message("CLAIM_ACTION")} ${faucetConfig.amount || ""} ${faucetConfig.symbol}`.trim()
}

async function loadConfig() {
  try {
    const data = await (await fetch(endpoint("/api/config"))).json()
    if (!data.success) return
    faucetConfig.network = data.network; faucetConfig.symbol = data.symbol || "TRX"; faucetConfig.amount = data.amount || ""; faucetConfig.explorer = data.explorer || "https://shasta.tronscan.org"
    setButtonText(); updateStatsUI()
  } catch (_) {}
}

async function loadStats() {
  const element = document.getElementById("stats")
  if (!element) return
  try {
    const response = await fetch(endpoint("/api/stats"))
    const data = await response.json()
    if (data.success) { statsData.claims = Number(data.claims) || 0; statsData.amount = Number(data.amount) || 0; faucetConfig.symbol = data.symbol || faucetConfig.symbol }
    updateStatsUI()
  } catch (_) { updateStatsUI() }
}

function updateStatsUI() {
  const element = document.getElementById("stats")
  if (element) element.innerHTML = `${statsData.claims.toLocaleString("en-US")} ${escapeHTML(message("CLAIMS"))} &bull; ${statsData.amount.toFixed(2)} ${escapeHTML(faucetConfig.symbol)} ${escapeHTML(message("DISTRIBUTED"))}`
}

async function loadStatus() {
  const element = document.getElementById("network-status")
  if (!element) return
  try {
    const response = await fetch(endpoint("/api/status"))
    const data = await response.json()
    if (!data.success) { element.innerHTML = renderMessage("STATUS_LOAD_FAILED"); return }
    const online = data.online === true || data.enabled === 1
    const avg = data.avgResponseMs ? (data.avgResponseMs / 1000).toFixed(1) : "-"
    element.innerHTML = `<span class="${online ? "network-online" : "network-offline"}"><span class="network-dot"></span>${message(online ? "ONLINE" : "OFFLINE")}</span><span class="network-avg">${message("AVG_RESPONSE")} ${avg}s</span>`
  } catch (_) { element.innerHTML = renderMessage("STATUS_UNAVAILABLE") }
}

function resetCaptcha() {
  claimToken = ""
  try { hcaptcha.reset() } catch (_) {}
}

function startCountdown(milliseconds) {
  const button = document.getElementById("btn")
  const status = document.getElementById("status")
  if (!button || !status) return
  clearInterval(countdownTimer)
  let seconds = Math.max(1, Math.ceil(milliseconds / 1000))
  button.disabled = true
  countdownTimer = setInterval(() => {
    const minutes = Math.floor(seconds / 60)
    const remainder = String(seconds % 60).padStart(2, "0")
    const wrap = status.querySelector(".cooldown-wrap")
    if (wrap) wrap.innerHTML = `<span class="cooldown">${message("COOLDOWN")} ${minutes}:${remainder}</span>`
    seconds -= 1
    if (seconds < 0) {
      clearInterval(countdownTimer)
      countdownTimer = null
      button.disabled = false
      setButtonText()
      if (wrap) wrap.innerHTML = ""
    }
  }, 1000)
}

async function claim() {
  if (isProcessing) return
  const wallet = document.getElementById("wallet")
  const status = document.getElementById("status")
  const button = document.getElementById("btn")
  if (!wallet || !status || !button) return
  const address = wallet.value.trim()
  if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address)) {
    status.innerHTML = renderMessage("INVALID_ADDRESS")
    return
  }
  if (!claimToken) {
    status.innerHTML = renderMessage("CAPTCHA_REQUIRED")
    return
  }
  isProcessing = true
  button.disabled = true
  button.setAttribute("aria-busy", "true")
  wallet.readOnly = true
  status.innerHTML = renderMessage("PROCESSING", "cooldown")
  button.innerHTML = `<span class="spinner"></span>${escapeHTML(message("SENDING"))} ${escapeHTML(faucetConfig.amount || "")} ${escapeHTML(faucetConfig.symbol)}`.trim()
  try {
    const response = await fetch("/api/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, token: claimToken, network: selectedNetwork() })
    })
    const data = await response.json()
    if (!data.success) {
      if (data.cooldownMs) { status.innerHTML = '<div class="cooldown-wrap"></div>'; startCountdown(Number(data.cooldownMs)); return }
      status.innerHTML = renderMessage(responseCode(data))
      return
    }
    const cooldownWrap = document.createElement("div"); cooldownWrap.className = "cooldown-wrap"
    const successWrap = document.createElement("div"); successWrap.className = "success-wrap"
    successWrap.innerHTML = `${renderMessage(responseCode(data, "SUCCESS"), "success")}<br><a class="tx-link" target="_blank" rel="noopener" href="${escapeHTML(data.explorer || "")}">${escapeHTML(message("VIEW_EXPLORER"))} ↗</a>`
    status.innerHTML = ""; status.appendChild(cooldownWrap); status.appendChild(successWrap)
    startCountdown(Number(data.cooldownMs || 0))
  } catch (_) {
    status.innerHTML = renderMessage("NETWORK_CONNECTION_FAILED")
  } finally {
    wallet.readOnly = false
    isProcessing = false
    button.removeAttribute("aria-busy")
    setButtonText()
    resetCaptcha()
    if (!countdownTimer) button.disabled = false
    loadStats()
    loadStatus()
  }
}

async function changeNetwork() {
  clearInterval(countdownTimer)
  countdownTimer = null
  document.getElementById("status").innerHTML = ""

  const button = document.getElementById("btn")
  if (button && !isProcessing) {
    button.disabled = false
    setButtonText()
  }

  await Promise.all([loadConfig(), loadStats(), loadStatus()])
}

document.addEventListener("DOMContentLoaded", async () => {
  document.getElementById("btn")?.addEventListener("click", claim)
  document.querySelectorAll('input[name="network"]').forEach(input => input.addEventListener("change", changeNetwork))
  document.body.addEventListener("click", event => { if (event.target.classList.contains("faq-question")) event.target.parentElement.classList.toggle("active") })
  const input = document.getElementById("wallet")
  input?.addEventListener("keydown", event => { if (event.key === "Enter") { event.preventDefault(); claim() } })
  input?.addEventListener("input", () => { if (!countdownTimer) document.getElementById("status").innerHTML = "" })
  try { await changeNetwork() } catch (_) {
    document.getElementById("status").innerHTML = renderMessage("STATUS_UNAVAILABLE")
  }
})
