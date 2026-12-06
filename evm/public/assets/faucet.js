/* =========================
GLOBAL STATE
========================= */
let countdownTimer = null
let isProcessing = false
let claimToken = ""
let claimCaptchaWidgetId = null

/* =========================
CAPTCHA LOADER
========================= */
window.ZalalenaCaptchaLoader =
  window.ZalalenaCaptchaLoader ||
  (function () {
    const providers = {
      hcaptcha: {
        globalName: "hcaptcha",
        base: "https://js.hcaptcha.com/1/api.js",
        src: "https://js.hcaptcha.com/1/api.js?render=explicit"
      },
      turnstile: {
        globalName: "turnstile",
        base: "https://challenges.cloudflare.com/turnstile/v0/api.js",
        src: "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"
      }
    }

    const loading = {}

    function isReady(name) {
      const provider =
        providers[name]

      if (!provider) {
        return false
      }

      const api =
        window[provider.globalName]

      return api && typeof api.render === "function"
    }

    function findScript(provider) {
      return Array.prototype.find.call(
        document.querySelectorAll("script[src]"),
        node => String(node.src || "").indexOf(provider.base) === 0
      )
    }

    function waitForReady(name, resolve, reject, attempts) {
      if (isReady(name)) {
        resolve()
        return
      }

      if (attempts <= 0) {
        reject(new Error(name + "-not-ready"))
        return
      }

      setTimeout(
        () => waitForReady(name, resolve, reject, attempts - 1),
        100
      )
    }

    function loadProvider(name) {
      if (isReady(name)) {
        return Promise.resolve()
      }

      if (loading[name]) {
        return loading[name]
      }

      const provider =
        providers[name]

      if (!provider) {
        return Promise.reject(new Error(name + "-unknown"))
      }

      loading[name] =
        new Promise((resolve, reject) => {
          let script =
            findScript(provider)

          if (!script) {
            script =
              document.createElement("script")

            script.src =
              provider.src

            script.async =
              true

            script.defer =
              true

            document.head.appendChild(
              script
            )
          }

          script.addEventListener(
            "load",
            () => waitForReady(name, resolve, reject, 80),
            { once: true }
          )

          script.addEventListener(
            "error",
            () => reject(new Error(name + "-load-failed")),
            { once: true }
          )

          waitForReady(name, resolve, reject, 80)
        })

      return loading[name]
    }

    return {
      isReady,
      loadProvider
    }
  })()

/* =========================
DETECT NETWORK
========================= */
const __slug =
  (
    window.location.pathname
      .split("/")
      .filter(Boolean)[0] || ""
  ).toLowerCase()

const __network =
  __slug

/* =========================
GLOBAL CONFIG
========================= */
let __explorer = ""
let __symbol = ""
let __amount = ""

let __statsData = {
  claims: 0,
  amount: 0
}

/* =========================
RESPONSE MESSAGES
========================= */
const RESPONSE_MESSAGES = {
  INVALID_ADDRESS: "Invalid address. Start with 0x...",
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
  REQUEST_REJECTED: "This request could not be processed. Please try again later.",
  FAUCET_BUSY: "Faucet is busy. Please try again in a moment.",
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
  TOKEN_FALLBACK: "token",
  ONLINE: "Online",
  OFFLINE: "Offline",
  AVG_RESPONSE: "Avg. Response Time:",
  CLAIMS: "Claims",
  DISTRIBUTED: "Distributed"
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

function formatNumber(value) {
  return Number(value || 0).toLocaleString("en-US")
}

/* =========================
MESSAGE HELPERS
========================= */
function getResponseCode(data, fallback = "UNKNOWN_ERROR") {
  if (!data) {
    return fallback
  }

  return data.code || fallback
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
      '<span class="error">' +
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
  if (__amount && __symbol) {
    return `${getResponseMessage("CLAIM_ACTION")} ${__amount} ${__symbol}`
  }

  if (__symbol) {
    return `${getResponseMessage("CLAIM_ACTION")} ${__symbol}`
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

function setClaimCaptchaLoading(active) {
  const target =
    document.getElementById(
      "claimCaptcha"
    )

  const box =
    target
      ? target.closest(".captcha-box")
      : null

  if (!box) {
    return
  }

  box.classList.toggle(
    "is-loading",
    !!active
  )
}

function renderClaimCaptcha() {
  const target =
    document.getElementById(
      "claimCaptcha"
    )

  if (
    !target ||
    claimCaptchaWidgetId !== null
  ) {
    return
  }

  const sitekey =
    target.getAttribute(
      "data-sitekey"
    )

  if (!sitekey) {
    setClaimCaptchaLoading(false)
    return
  }

  setClaimCaptchaLoading(true)

  window.ZalalenaCaptchaLoader
    .loadProvider("hcaptcha")
    .then(() => {
      if (
        claimCaptchaWidgetId !== null ||
        !window.hcaptcha ||
        typeof window.hcaptcha.render !== "function"
      ) {
        return
      }

      claimCaptchaWidgetId =
        window.hcaptcha.render(
          target,
          {
            sitekey,
            callback: setClaimToken,
            theme:
              target.getAttribute(
                "data-theme"
              ) || "dark"
          }
        )

      setClaimCaptchaLoading(false)
    })
    .catch(() => {
      setClaimCaptchaLoading(false)
    })
}

/* =========================
RESET CAPTCHA
========================= */
function resetCaptcha() {
  claimToken = ""

  try {
    if (claimCaptchaWidgetId !== null) {
      hcaptcha.reset(
        claimCaptchaWidgetId
      )
    } else {
      hcaptcha.reset()
    }
  } catch (_) {}
}

/* =========================
LOAD CONFIG
========================= */
async function loadConfig() {
  try {
    const res = await fetch(
      `/api/${__network}/config`
    )

    const data =
      await res.json()

    if (!data.success) {
      return
    }

    __explorer =
      data.explorer || ""

    __symbol =
      data.symbol || ""

    __amount =
      data.amount ||
      data.claimAmount ||
      data.claim ||
      ""

    setButtonText()
    updateStatsUI()
  } catch (_) {}
}

/* =========================
LOAD STATS
========================= */
async function loadStats() {
  try {
    const res = await fetch(
      `/api/${__network}/stats`
    )

    const data =
      await res.json()

    if (data.success) {
      __statsData.claims =
        Number(data.claims) || 0

      __statsData.amount =
        Number(
          data.amount || 0
        )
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
    document.getElementById(
      "faucet-status"
    )

  if (!el) {
    return
  }

  try {
    const res = await fetch(
      `/api/${__network}/status`
    )

    const data =
      await res.json()

    if (!data.success) {
      el.innerHTML =
        renderMessage("STATUS_LOAD_FAILED")

      return
    }

    const online =
      data.enabled === 1

    const avg =
      data.avgResponseMs
        ? (
            data.avgResponseMs / 1000
          ).toFixed(1)
        : "-"

    el.innerHTML = `
<span class="${
  online
    ? "status-online"
    : "status-offline"
}">
<span class="status-dot"></span>
${
  online
    ? getResponseMessage("ONLINE")
    : getResponseMessage("OFFLINE")
}
</span>

<span class="avg-response">
⚡ ${getResponseMessage("AVG_RESPONSE")} ${avg}s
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
    document.getElementById(
      "stats"
    )

  if (!el) {
    return
  }

  if (!__symbol) {
    el.innerHTML =
      getResponseMessage("STATS_LOADING")

    return
  }

  el.innerHTML =
    formatNumber(__statsData.claims) +
    " " +
    escapeHTML(getResponseMessage("CLAIMS")) +
    " • " +
    __statsData.amount.toFixed(
      2
    ) +
    " " +
    escapeHTML(__symbol) +
    " " +
    escapeHTML(getResponseMessage("DISTRIBUTED"))
}

/* =========================
COUNTDOWN
========================= */
function startCountdown(input) {
  if (countdownTimer) {
    clearInterval(
      countdownTimer
    )
  }

  const status =
    document.getElementById(
      "status"
    )

  const btn =
    document.getElementById(
      "btn"
    )

  const walletInput =
    document.getElementById(
      "wallet"
    )

  if (
    !status ||
    !btn
  ) {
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
        Math.floor(
          seconds / 60
        )

      let remainingSeconds =
        seconds % 60

      if (
        remainingSeconds < 10
      ) {
        remainingSeconds =
          "0" +
          remainingSeconds
      }

      const cooldownWrap =
        status.querySelector(
          ".cooldown-wrap"
        )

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
        clearInterval(
          countdownTimer
        )

        countdownTimer = null

        if (cooldownWrap) {
          cooldownWrap.innerHTML =
            ""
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
    document.getElementById(
      "wallet"
    )

  const status =
    document.getElementById(
      "status"
    )

  const btn =
    document.getElementById(
      "btn"
    )

  if (
    !walletInput ||
    !status ||
    !btn
  ) {
    isProcessing = false
    return
  }

  const wallet =
    walletInput.value
      .trim()
      .toLowerCase()

  /* =========================
  VALIDATE ADDRESS
  ========================= */
  if (
    !/^0x[a-f0-9]{40}$/.test(
      wallet
    )
  ) {
    status.innerHTML =
      renderMessage("INVALID_ADDRESS")

    isProcessing = false

    return
  }

  /* =========================
  CAPTCHA REQUIRED
  ========================= */
  if (!claimToken) {
    status.innerHTML =
      renderMessage("CAPTCHA_REQUIRED")

    isProcessing = false

    return
  }

  /* =========================
  LOCK UI
  ========================= */
  btn.disabled = true

  walletInput.readOnly = true

  status.innerHTML =
    renderMessage("PROCESSING", "cooldown")

  btn.innerHTML =
    `<span class="spinner"></span>${escapeHTML(getResponseMessage("SENDING"))} ${
      __amount || ""
    } ${
      __symbol || getResponseMessage("TOKEN_FALLBACK")
    }...`

  try {
    const res = await fetch(
      `/api/${__network}/request`,
      {
        method: "POST",

        headers: {
          "Content-Type":
            "application/json"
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
      const explorer =
        data.explorer ||
        __explorer

      const explorerLink =
        explorer &&
        data.hash
          ? '<a target="_blank" rel="noopener" href="' +
            escapeHTML(
              explorer
            ) +
            "/tx/" +
            escapeHTML(
              data.hash
            ) +
            '">' +
            escapeHTML(getResponseMessage("VIEW_EXPLORER")) +
            " ↗" +
            "</a>"
          : ""

      /* =========================
      CREATE NODE
      ========================= */
      const cooldownWrap =
        document.createElement(
          "div"
        )

      cooldownWrap.className =
        "cooldown-wrap"

      const successWrap =
        document.createElement(
          "div"
        )

      successWrap.className =
        "success-wrap"

      successWrap.innerHTML =
        renderSuccessMessage(data) +
        "<br>" +
        explorerLink

      /* =========================
      CLEAR STATUS
      ========================= */
      status.innerHTML = ""

      /* =========================
      APPEND NODE
      ========================= */
      status.appendChild(
        cooldownWrap
      )

      status.appendChild(
        successWrap
      )

      if (data.cooldownMs) {
        isCooldown = true

        startCountdown(
          Number(
            data.cooldownMs
          )
        )
      }
    } else {
      if (
        data.cooldownMs ||
        data.cooldown
      ) {
        isCooldown = true

        status.innerHTML =
          '<div class="cooldown-wrap"></div>'

        startCountdown(
          Number(
            data.cooldownMs ||
              data.cooldown *
                60 *
                1000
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
    document.getElementById(
      "btn"
    )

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
    document.getElementById(
      "wallet"
    )

  const status =
    document.getElementById(
      "status"
    )

  const btn =
    document.getElementById(
      "btn"
    )

  if (input && btn) {
    input.setAttribute("enterkeyhint", "go")

    const submitFormId =
      "claimSubmitForm"

    let submitForm =
      document.getElementById(
        submitFormId
      )

    if (!submitForm) {
      submitForm =
        document.createElement("form")

      submitForm.id =
        submitFormId

      submitForm.style.display =
        "none"

      document.body.appendChild(
        submitForm
      )
    }

    input.setAttribute(
      "form",
      submitFormId
    )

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
        if (
          status &&
          !countdownTimer
        ) {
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
    const walletInput =
      document.getElementById(
        "wallet"
      )

    if (walletInput) {
      walletInput.placeholder =
        "Enter wallet address"
    }

    loadConfig()
    loadStats()
    loadStatus()
    initEvents()
    initInput()
    renderClaimCaptcha()
  }
)
