let countdownTimer = null
let isProcessing = false
let claimToken = ""

/* =========================
GLOBAL STATE
========================= */
let faucetConfig = {
  symbol: "AVAX",
  amount: "",
  explorer: "https://subnets-test.avax.network/p-chain",
  network: "fuji"
}

let statsData = {
  claims: 0,
  amount: 0
}

/* =========================
RESPONSE MESSAGES
========================= */
const RESPONSE_MESSAGES = {
  INVALID_ADDRESS: "Invalid P-Chain address. Start with fuji1 or P-fuji1.",
  CAPTCHA_REQUIRED: "Complete captcha verification",
  CAPTCHA_FAILED: "Request could not be validated. Please try again later.",
  VERIFY_AGAIN: "Please verify again.",
  NETWORK_DISABLED: "This network is temporarily unavailable.",
  TOO_MANY_REQUESTS: "Too many requests. Please wait a moment.",
  MULTI_WALLET: "Too many requests from this network. Please try again later.",
  DAILY_LIMIT: "Daily request limit reached.",
  WALLET_LIMIT: "Daily wallet limit reached.",
  COOLDOWN: "Next claim available in:",
  ADDRESS_LOCK: "Your previous request is still processing.",
  PROVIDER_LIMIT: "Request temporarily limited.",
  DATACENTER_DISABLED: "Please use a regular internet connection to access this faucet.",
  FAUCET_BUSY: "Faucet is busy. Please try again in a moment.",
  FAUCET_LOW_BALANCE: "Faucet P-Chain balance is temporarily too low. Please try again later.",
  REQUEST_BUSY: "Your previous request is still processing.",
  SUCCESS: "Transaction sent successfully",
  MINI_REWARD_SUCCESS: "Mini reward sent successfully",
  MINI_REWARD_DETAIL: "Eligible claims receive the standard faucet reward.",
  UNKNOWN_ERROR: "Request could not be completed. Please try again.",
  STATUS_LOAD_FAILED: "Unable to load faucet status.",
  STATUS_UNAVAILABLE: "Faucet status unavailable",
  STATS_LOADING: "Loading stats...",
  PROCESSING: "Processing your claim...",
  NETWORK_CONNECTION_FAILED: "Network connection failed. Please try again.",
  VIEW_EXPLORER: "View on Explorer",
  CLAIM_TOKEN: "Claim Token",
  CLAIM_ACTION: "Claim",
  SENDING: "Sending",
  TOKEN_FALLBACK: "AVAX",
  ONLINE: "Online",
  OFFLINE: "Offline",
  AVG_RESPONSE: "Avg. Response Time:",
  CLAIMS: "Claims",
  DISTRIBUTED: "Distributed"
}

const RESPONSE_ALIASES = {
  "captcha required": "CAPTCHA_REQUIRED",
  "cooldown": "COOLDOWN",
  "daily request limit reached for this network.": "DAILY_LIMIT",
  "daily wallet limit reached.": "WALLET_LIMIT",
  "faucet is busy. please try again later.": "FAUCET_BUSY",
  "faucet is busy. please try again in a moment.": "FAUCET_BUSY",
  "faucet is temporarily busy. please try again shortly.": "FAUCET_BUSY",
  "faucet p-chain balance is temporarily too low. please try again later.": "FAUCET_LOW_BALANCE",
  "invalid avalanche p-chain wallet address": "INVALID_ADDRESS",
  "please verify again.": "VERIFY_AGAIN",
  "request temporarily unavailable.": "PROVIDER_LIMIT",
  "this network is temporarily unavailable.": "NETWORK_DISABLED",
  "too many requests. please wait a moment.": "TOO_MANY_REQUESTS",
  "too many wallets from same network.": "MULTI_WALLET",
  "verification failed. please try again.": "CAPTCHA_FAILED",
  "wallet required": "INVALID_ADDRESS",
  "we could not verify this browser. please refresh and try again.": "VERIFY_AGAIN",
  "your previous request is still processing.": "REQUEST_BUSY"
}

/* =========================
HTML ESCAPE
========================= */
function escapeHTML(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;")
}

/* =========================
MESSAGE HELPERS
========================= */
function getResponseCode(data, fallback = "UNKNOWN_ERROR") {
  if (!data) {
    return fallback
  }

  if (data.code) {
    return data.code
  }

  const error =
    String(data.error || "").trim().toLowerCase()

  return RESPONSE_ALIASES[error] || fallback
}

function getResponseMessage(code) {
  return RESPONSE_MESSAGES[code] || RESPONSE_MESSAGES.UNKNOWN_ERROR
}

function renderMessage(code, className = "error") {
  return (
    '<span class="' +
    className +
    '">' +
    escapeHTML(getResponseMessage(code)) +
    "</span>"
  )
}

function renderSuccessMessage(data) {
  if (data.isMiniReward) {
    const amount =
      data.amount && data.symbol
        ? ": " +
          escapeHTML(data.amount) +
          " " +
          escapeHTML(data.symbol)
        : ""

    return (
      renderMessage("MINI_REWARD_SUCCESS", "success") +
      amount +
      "<br>" +
      '<span class="success-detail">' +
      escapeHTML(getResponseMessage("MINI_REWARD_DETAIL")) +
      "</span>"
    )
  }

  return renderMessage(getResponseCode(data, "SUCCESS"), "success")
}

/* =========================
BUTTON LABEL
========================= */
function getButtonLabel() {
  if (faucetConfig.amount && faucetConfig.symbol) {
    return `${getResponseMessage("CLAIM_ACTION")} ${faucetConfig.amount} ${faucetConfig.symbol}`
  }

  if (faucetConfig.symbol) {
    return `${getResponseMessage("CLAIM_ACTION")} ${faucetConfig.symbol}`
  }

  return getResponseMessage("CLAIM_TOKEN")
}

/* =========================
BUTTON TEXT
========================= */
function setButtonText() {
  const btn =
    document.getElementById("btn")

  if (!btn) {
    return
  }

  btn.innerText =
    getButtonLabel()
}

/* =========================
CAPTCHA CALLBACK
========================= */
function setClaimToken(token) {
  claimToken = token
}

/* =========================
RESET CAPTCHA
========================= */
function resetCaptcha() {
  claimToken = ""

  try {
    turnstile.reset()
  } catch (_) {}
}

/* =========================
LOAD CONFIG
========================= */
async function loadConfig() {
  try {
    const res = await fetch("/api/config")
    const data = await res.json()

    if (!data.success) {
      return
    }

    faucetConfig = {
      symbol: data.symbol || "AVAX",
      amount:
        data.amount ||
        data.claimAmount ||
        data.claim ||
        "",
      explorer:
        data.explorer ||
        "https://subnets-test.avax.network/p-chain",
      network:
        data.network ||
        data.cluster ||
        "testnet"
    }

    setButtonText()
    updateStatsUI()
  } catch (_) {}
}

/* =========================
LOAD STATS
========================= */
async function loadStats() {
  try {
    const res = await fetch("/api/stats")
    const data = await res.json()

    if (data.success) {
      statsData.claims =
        Number(data.claims) || 0

      statsData.amount =
        Number(data.amount || 0)

      if (data.symbol) {
        faucetConfig.symbol =
          data.symbol
      }
    }

    updateStatsUI()
  } catch (_) {
    updateStatsUI()
  }
}

/* =========================
LOAD STATUS
========================= */
async function loadStatus() {
  const el =
    document.getElementById("network-status") ||
    document.getElementById("faucet-status")

  if (!el) {
    return
  }

  try {
    const res = await fetch("/api/status")
    const data = await res.json()

    if (!data.success) {
      el.innerHTML =
        renderMessage("STATUS_LOAD_FAILED")

      return
    }

    const online =
      data.online === true ||
      data.enabled === 1

    const avg =
      data.avgResponseMs
        ? (data.avgResponseMs / 1000).toFixed(1)
        : "-"

    el.innerHTML = `
<span class="${
  online
    ? "network-online"
    : "network-offline"
}">
<span class="network-dot"></span>
${
  online
    ? getResponseMessage("ONLINE")
    : getResponseMessage("OFFLINE")
}
</span>

<span class="network-avg">
${getResponseMessage("AVG_RESPONSE")} ${avg}s
</span>
`
  } catch (_) {
    el.innerHTML =
      renderMessage("STATUS_UNAVAILABLE")
  }
}

/* =========================
RENDER STATS
========================= */
function updateStatsUI() {
  const el =
    document.getElementById("stats")

  if (!el) {
    return
  }

  const symbol =
    faucetConfig.symbol || "AVAX"

  el.innerHTML =
    statsData.claims.toLocaleString("en-US") +
    " " +
    escapeHTML(getResponseMessage("CLAIMS")) +
    " &bull; " +
    statsData.amount.toFixed(2) +
    " " +
    escapeHTML(symbol) +
    " " +
    escapeHTML(getResponseMessage("DISTRIBUTED"))
}

/* =========================
EXPLORER LINK
========================= */
function buildExplorerUrl(data) {
  if (data.explorer) {
    return data.explorer
  }

  if (!data.hash) {
    return ""
  }

  const base =
    faucetConfig.explorer ||
    "https://subnets-test.avax.network/p-chain"

  const network =
    faucetConfig.network ||
    faucetConfig.cluster ||
    "testnet"

  const cleanBase =
    base.replace(/\/$/, "")

  if (cleanBase.includes("avax.network/p-chain")) {
    return cleanBase + "/tx/" + encodeURIComponent(data.hash)
  }

  const separator =
    cleanBase.includes("?")
      ? "&"
      : "?"

  return (
    cleanBase +
    "/tx/" +
    encodeURIComponent(data.hash) +
    separator +
    "network=" +
    encodeURIComponent(network)
  )
}

/* =========================
COUNTDOWN
========================= */
function startCountdown(input) {
  if (countdownTimer) {
    clearInterval(countdownTimer)
  }

  const status =
    document.getElementById("status")

  const btn =
    document.getElementById("btn")

  const walletInput =
    document.getElementById("wallet")

  if (!status || !btn) {
    return
  }

  let seconds =
    typeof input === "number"
      ? Math.ceil(input / 1000)
      : 0

  if (seconds <= 0) {
    seconds = 60
  }

  btn.disabled = true

  if (walletInput) {
    walletInput.readOnly = false
  }

  countdownTimer =
    setInterval(() => {
      const minutes =
        Math.floor(seconds / 60)

      let remainingSeconds =
        seconds % 60

      if (remainingSeconds < 10) {
        remainingSeconds =
          "0" + remainingSeconds
      }

      const cooldownWrap =
        status.querySelector(".cooldown-wrap")

      if (cooldownWrap) {
        cooldownWrap.innerHTML =
          '<span class="cooldown">' +
          escapeHTML(getResponseMessage("COOLDOWN")) +
          " " +
          minutes +
          ":" +
          remainingSeconds +
          "</span>"
      }

      seconds -= 1

      if (seconds < 0) {
        clearInterval(countdownTimer)
        countdownTimer = null

        if (cooldownWrap) {
          cooldownWrap.innerHTML = ""
        }

        btn.disabled = false
        setButtonText()
      }
    }, 1000)
}

/* =========================
CLAIM FINAL
========================= */
async function claim() {
  if (isProcessing) {
    return
  }

  isProcessing = true
  let isCooldown = false

  const walletInput =
    document.getElementById("wallet")

  const status =
    document.getElementById("status")

  const btn =
    document.getElementById("btn")

  if (!walletInput || !status || !btn) {
    isProcessing = false
    return
  }

  let wallet =
    walletInput.value.trim()

  if (wallet.toLowerCase().startsWith("fuji1")) {
    wallet = "P-" + wallet
    walletInput.value = wallet
  }

  const pChainRegex =
    /^P-fuji1[023456789acdefghjklmnpqrstuvwxyz]{38}$/

  if (!pChainRegex.test(wallet)) {
    status.innerHTML =
      renderMessage("INVALID_ADDRESS")

    isProcessing = false
    return
  }

  if (!claimToken) {
    status.innerHTML =
      renderMessage("CAPTCHA_REQUIRED")

    isProcessing = false
    return
  }

  btn.disabled = true
  walletInput.readOnly = true

  status.innerHTML =
    renderMessage("PROCESSING", "cooldown")

  btn.innerHTML =
    `<span class="spinner"></span>${escapeHTML(getResponseMessage("SENDING"))} ${
      faucetConfig.amount || ""
    } ${
      faucetConfig.symbol || getResponseMessage("TOKEN_FALLBACK")
    }...`

  try {
    const res = await fetch(
      "/api/request",
      {
        method: "POST",

        headers: {
          "Content-Type": "application/json"
        },

        body: JSON.stringify({
          address: wallet,
          token: claimToken
        })
      }
    )

    const data =
      await res.json()

    if (data.success) {
      const explorerUrl =
        buildExplorerUrl(data)

      const explorerLink =
        explorerUrl
          ? '<a class="tx-link" target="_blank" rel="noopener" href="' +
            escapeHTML(explorerUrl) +
            '">' +
            escapeHTML(getResponseMessage("VIEW_EXPLORER")) +
            " ↗" +
            "</a>"
          : ""

      const cooldownWrap =
        document.createElement("div")

      cooldownWrap.className =
        "cooldown-wrap"

      const successWrap =
        document.createElement("div")

      successWrap.className =
        "success-wrap"

      successWrap.innerHTML =
        renderSuccessMessage(data) +
        "<br>" +
        explorerLink

      status.innerHTML = ""
      status.appendChild(cooldownWrap)
      status.appendChild(successWrap)

      if (data.cooldownMs) {
        isCooldown = true
        startCountdown(Number(data.cooldownMs))
      }
    } else {
      if (data.cooldownMs || data.cooldown) {
        isCooldown = true

        status.innerHTML =
          '<div class="cooldown-wrap"></div>'

        startCountdown(
          Number(
            data.cooldownMs ||
              data.cooldown * 60 * 1000
          )
        )

        return
      }

      status.innerHTML =
        renderMessage(getResponseCode(data))
    }
  } catch (_) {
    status.innerHTML =
      renderMessage("NETWORK_CONNECTION_FAILED")
  } finally {
    setButtonText()

    if (!isCooldown) {
      btn.disabled = false
    }

    walletInput.readOnly = false
    isProcessing = false
    resetCaptcha()
    loadStats()
    loadStatus()
  }
}

/* =========================
EVENTS
========================= */
function initEvents() {
  const btn =
    document.getElementById("btn")

  if (btn) {
    btn.onclick = claim
  }

  document.body.addEventListener(
    "click",
    event => {
      if (
        event.target.classList.contains(
          "faq-question"
        )
      ) {
        event.target.parentElement.classList.toggle(
          "active"
        )
      }
    }
  )
}

/* =========================
INPUT
========================= */
function initInput() {
  const input =
    document.getElementById("wallet")

  const status =
    document.getElementById("status")

  const btn =
    document.getElementById("btn")

  if (input && btn) {
    input.setAttribute("enterkeyhint", "go")

    const submitFormId =
      "claimSubmitForm"

    let submitForm =
      document.getElementById(submitFormId)

    if (!submitForm) {
      submitForm =
        document.createElement("form")

      submitForm.id =
        submitFormId

      submitForm.style.display =
        "none"

      document.body.appendChild(submitForm)
    }

    input.setAttribute("form", submitFormId)

    submitForm.addEventListener(
      "submit",
      event => {
        event.preventDefault()
        claim()
      }
    )

    const submitOnEnter =
      event => {
        if (
          event.key !== "Enter" &&
          event.keyCode !== 13
        ) {
          return
        }

        event.preventDefault()
        btn.click()
      }

    input.addEventListener(
      "keydown",
      submitOnEnter
    )

    input.addEventListener(
      "keypress",
      submitOnEnter
    )

    input.addEventListener(
      "keyup",
      submitOnEnter
    )

    input.addEventListener(
      "input",
      () => {
        if (status && !countdownTimer) {
          status.innerHTML = ""
        }
      }
    )
  }
}

/* =========================
INIT
========================= */
document.addEventListener(
  "DOMContentLoaded",
  () => {
    loadConfig()
    loadStats()
    loadStatus()
    initEvents()
    initInput()
  }
)
