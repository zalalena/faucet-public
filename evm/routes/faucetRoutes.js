const express = require("express")
const path = require("path")
const fs = require("fs")
const crypto = require("crypto")
const net = require("net")
const ads = require("../../ads/ads")
const { sanitizePublicTemplate } = require("../../home/services/publicTemplate")
const { verifyHCaptcha } = require("../services/captcha")

/* =========================
FETCH COMPATIBILITY
========================= */
const fetchFn =
  global.fetch ||
  ((...args) =>
    import("node-fetch").then(({ default: fetch }) => fetch(...args)))

/* =========================
ROUTER
========================= */
const router = express.Router()
let reputationService = null
let gateIPCacheStatement = null
let faucetAssetHelper = assetPath => assetPath
let homeAssetHelper = assetPath => assetPath

const CAPTCHA_MODE = Object.freeze({
  TURNSTILE: 1,
  GATE_HCAPTCHA: 2
})

const gateChallenges = new Map()
const GATE_CHALLENGE_TTL_MS = Math.max(
  30000,
  Number(process.env.GATE_CHALLENGE_TTL_MS || 5 * 60 * 1000)
)

const GATE_TURNSTILE_SITEKEY =
  String(process.env.GATE_TURNSTILE_SITEKEY || process.env.TURNSTILE_SITEKEY || "0x4AAAAAACq38w2OzaqdZxU9")

const GATE_HCAPTCHA_SITEKEY =
  String(process.env.GATE_HCAPTCHA_SITEKEY || process.env.HCAPTCHA_SITEKEY || "")

/* =========================
VIEW PATH
========================= */
const homeViewsPath = path.join(__dirname, "../../home/views")
const pagesPath = path.join(homeViewsPath, "pages")
const faucetPath = path.join(__dirname, "../views/faucet")

/* =========================
CACHE LAYOUT
========================= */
const layoutPaths = {
  head: path.join(homeViewsPath, "layout/head.html"),
  header: path.join(homeViewsPath, "layout/header.html"),
  footer: path.join(homeViewsPath, "layout/footer.html")
}
const layoutCache = new Map()

function loadLayout(name) {
  const filePath = layoutPaths[name]
  const stat = fs.statSync(filePath)
  const signature = `${stat.mtimeMs}:${stat.size}`
  const cached = layoutCache.get(name)

  if (cached?.signature === signature) {
    return cached.content
  }

  const content = fs.readFileSync(filePath, "utf8")
  layoutCache.set(name, { signature, content })

  return content
}

/* =========================
SECRET
========================= */
const SECRET =
  process.env.VERIFY_SECRET ||
  (process.env.NODE_ENV === "production" ? "" : "CHANGE_THIS_SECRET")

if (!SECRET) {
  console.error("[INIT ERROR] VERIFY_SECRET missing")
  process.exit(1)
}

/* =========================
SIGN FUNCTION
========================= */
function sign(data, ip) {
  return crypto
    .createHmac("sha256", SECRET)
    .update(`${data}|${ip}`)
    .digest("hex")
}

/* =========================
SAFE COMPARE
========================= */
function safeEqual(a, b) {
  const aBuf = Buffer.from(String(a))
  const bBuf = Buffer.from(String(b))

  if (aBuf.length !== bBuf.length) {
    return false
  }

  return crypto.timingSafeEqual(aBuf, bBuf)
}

/* =========================
REPUTATION FRONT GATE
========================= */
function setReputationService(service) {
  reputationService = service
}

function setGateIPCacheStatement(statement) {
  gateIPCacheStatement = statement
}

function setAssetHelpers({ faucet, home } = {}) {
  if (typeof faucet === "function") {
    faucetAssetHelper = faucet
  }

  if (typeof home === "function") {
    homeAssetHelper = home
  }
}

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

function frontGateAllows(req, res) {
  return true
}

function normalizeNetwork(value = "") {
  const network = String(value || "").trim().toLowerCase()
  return /^[a-z0-9-]{1,40}$/.test(network) ? network : ""
}

function getRequestNetwork(req) {
  const fromQuery = normalizeNetwork(req.query?.network)
  if (fromQuery) return fromQuery

  try {
    const referer = String(req.headers.referer || "")
    const parsed = new URL(referer, "http://local")
    const slug = parsed.pathname.split("/").filter(Boolean)[0]
    return normalizeNetwork(slug)
  } catch (_) {
    return ""
  }
}

function getCachedIPIntel(ip) {
  if (!gateIPCacheStatement) return {}

  try {
    const row = gateIPCacheStatement.get(ip)
    if (!row) return {}
    return {
      country: row.country || row.country_code || "",
      provider: row.provider || row.org || "",
      asn: row.asn || ""
    }
  } catch (err) {
    console.error("[GATE IP CACHE ERROR]", err)
    return {}
  }
}

function cleanupGateChallenges() {
  const current = Date.now()
  for (const [challengeId, challenge] of gateChallenges) {
    if (Number(challenge.expiresAt || 0) <= current) gateChallenges.delete(challengeId)
  }
}

function createGateChallenge({ ip, network, captchaMode }) {
  cleanupGateChallenges()
  const challengeId = crypto.randomUUID()
  const current = Date.now()
  gateChallenges.set(challengeId, {
    ip,
    network,
    captchaMode,
    createdAt: current,
    expiresAt: current + GATE_CHALLENGE_TTL_MS
  })
  return challengeId
}

function consumeGateChallenge(challengeId, ip) {
  cleanupGateChallenges()
  const id = String(challengeId || "").trim()
  const challenge = gateChallenges.get(id)
  if (!challenge) return null
  gateChallenges.delete(id)
  if (challenge.ip !== ip) return null
  if (Number(challenge.expiresAt || 0) <= Date.now()) return null
  return challenge
}

function gateSitekey(captchaMode) {
  if (Number(captchaMode) === CAPTCHA_MODE.GATE_HCAPTCHA) return GATE_HCAPTCHA_SITEKEY
  return GATE_TURNSTILE_SITEKEY
}

/* =========================
VERIFY RATE LIMIT
========================= */
const verifyRate = new Map()

const BURST_WINDOW = Number(process.env.VERIFY_BURST_WINDOW_MS || 10 * 1000)
const BURST_LIMIT = Number(process.env.VERIFY_BURST_LIMIT || 5)
const RATE_WINDOW = Number(process.env.VERIFY_RATE_WINDOW_MS || 60 * 1000)
const RATE_LIMIT = Number(process.env.VERIFY_RATE_LIMIT || 15)

setInterval(() => {
  const current = Date.now()

  for (const [ip, data] of verifyRate) {
    const burst = data.burst.filter(time => current - time < BURST_WINDOW)
    const rate = data.rate.filter(time => current - time < RATE_WINDOW)

    if (burst.length || rate.length) {
      verifyRate.set(ip, { burst, rate })
    } else {
      verifyRate.delete(ip)
    }
  }
}, 30000)

function isVerifyLimited(ip) {
  if (!verifyRate.has(ip)) {
    verifyRate.set(ip, {
      burst: [],
      rate: []
    })
  }

  const current = Date.now()
  const data = verifyRate.get(ip)

  data.burst = data.burst.filter(time => current - time < BURST_WINDOW)
  data.rate = data.rate.filter(time => current - time < RATE_WINDOW)

  if (data.burst.length >= BURST_LIMIT) {
    return true
  }

  if (data.rate.length >= RATE_LIMIT) {
    return true
  }

  data.burst.push(current)
  data.rate.push(current)
  verifyRate.set(ip, data)

  return false
}

/* =========================
VERIFY CHECK
========================= */
function isVerified(req) {
  const ip = req.ip
  const cookie = req.headers.cookie || ""
  const match = cookie.match(/(?:^|;\s*)verified=([^;]+)/)

  if (!match) {
    return false
  }

  const value = decodeURIComponent(match[1])
  const parts = value.split(".")

  if (parts.length !== 2) {
    return false
  }

  const timestamp = parts[0]
  const signature = parts[1]
  const createdAt = Number(timestamp)

  if (!Number.isFinite(createdAt)) {
    return false
  }

  const current = Date.now()
  const maxAge = Number(process.env.VERIFY_COOKIE_MAX_AGE_MS || 6 * 60 * 60 * 1000)

  if (createdAt > current + 60 * 1000) {
    return false
  }

  if (current - createdAt > maxAge) {
    return false
  }

  return safeEqual(signature, sign(timestamp, ip))
}

/* =========================
CHECK VERIFIED
========================= */
router.get("/check-verified", (req, res) => {
  return res.json({
    verified: isVerified(req)
  })
})

/* =========================
SEO PARSER
========================= */
function extractHead(content) {
  const match = content.match(/<head-content>([\s\S]*?)<\/head-content>/i)
  return match ? match[1].trim() : ""
}

function removeHeadContent(content) {
  return content.replace(/<head-content>[\s\S]*?<\/head-content>/i, "")
}

/* =========================
RENDER ENGINE
========================= */
function injectCaptchaSitekeys(html) {
  return html
    .replaceAll("{{HCAPTCHA_SITEKEY}}", process.env.HCAPTCHA_SITEKEY || "")
    .replaceAll("{{GATE_TURNSTILE_SITEKEY}}", GATE_TURNSTILE_SITEKEY)
    .replaceAll("{{GATE_HCAPTCHA_SITEKEY}}", GATE_HCAPTCHA_SITEKEY)
}

function injectAssetVersions(html, assetHelper) {
  return html.replace(
    /{{\s*asset\(\s*(["'])(.*?)\1\s*\)\s*}}/g,
    (_, quote, assetPath) => assetHelper(assetPath)
  )
}

function renderPage(filePath) {
  try {
    const content = injectCaptchaSitekeys(
      sanitizePublicTemplate(fs.readFileSync(filePath, "utf8"))
    )
    const pageHead = extractHead(content)
    const pageBody = removeHeadContent(content)
    const pageName = path.basename(filePath, ".html")
    const isFaucetPage = path.dirname(filePath) === faucetPath
    const finalHead = injectAssetVersions(
      loadLayout("head").replace("{{HEAD}}", pageHead),
      homeAssetHelper
    )
    const header = injectAssetVersions(loadLayout("header"), homeAssetHelper)
    const footer = injectAssetVersions(loadLayout("footer"), homeAssetHelper)
    const versionedPageBody = injectAssetVersions(
      pageBody,
      isFaucetPage ? faucetAssetHelper : homeAssetHelper
    )

    return `
<!DOCTYPE html>
<html lang="en">
${finalHead}

<body class="${pageName === "index" ? "homepage" : "faucet-page"}">

${header}

${ads.render("headerBottom")}

${versionedPageBody}

${isFaucetPage ? ads.renderBitmedia() : ""}

${footer}

</body>
</html>
`
  } catch (err) {
    console.error("[RENDER ERROR]", err)
    return "<h1>500 Internal Server Error</h1>"
  }
}

/* =========================
GATE CHALLENGE
========================= */
router.get("/gate-challenge", (req, res) => {
  const ip = normalizeIP(req.ip)
  const network = getRequestNetwork(req)
  const intel = getCachedIPIntel(ip)
  const decision = reputationService?.decideGateCaptcha
    ? reputationService.decideGateCaptcha({
        ip,
        network,
        country: intel.country,
        provider: intel.provider,
        asn: intel.asn
      })
    : { captchaMode: CAPTCHA_MODE.TURNSTILE }

  const captchaMode =
    Number(decision.captchaMode || decision.mode) === CAPTCHA_MODE.GATE_HCAPTCHA
      ? CAPTCHA_MODE.GATE_HCAPTCHA
      : CAPTCHA_MODE.TURNSTILE

  const challengeId = createGateChallenge({ ip, network, captchaMode })

  return res.json({
    success: true,
    challengeId,
    captchaMode,
    sitekey: gateSitekey(captchaMode),
    expiresInMs: GATE_CHALLENGE_TTL_MS
  })
})
/* =========================
VERIFY PASS
========================= */
router.post("/verify-pass", async (req, res) => {
  let timer = null

  try {
    const ip = normalizeIP(req.ip)

    if (isVerifyLimited(ip)) {
      await new Promise(resolve => setTimeout(resolve, 300))

      return res.status(429).json({
        success: false,
        error: "Too many attempts. Please wait."
      })
    }

    const token = String(req.body?.token || "").trim()
    const challengeId = String(req.body?.challengeId || "").trim()
    const challenge = consumeGateChallenge(challengeId, ip)

    if (!token || !challenge) {
      return res.status(400).json({
        success: false,
        error: "Verification failed."
      })
    }

    let result

    if (Number(challenge.captchaMode) === CAPTCHA_MODE.GATE_HCAPTCHA) {
      result = await verifyHCaptcha({
        fetchFn,
        secret: process.env.GATE_HCAPTCHA_SECRET_KEY || process.env.HCAPTCHA_SECRET_KEY,
        sitekey: GATE_HCAPTCHA_SITEKEY,
        token,
        remoteIp: ip
      })
    } else {
      const params = new URLSearchParams()
      params.append("secret", process.env.TURNSTILE_SECRET)
      params.append("response", token)
      params.append("remoteip", ip)

      const controller = new AbortController()
      timer = setTimeout(() => controller.abort(), 10000)

      const verifyRes = await fetchFn(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        {
          method: "POST",
          body: params,
          signal: controller.signal
        }
      )

      clearTimeout(timer)
      timer = null

      result = await verifyRes.json()
    }

    if (!result.success) {
      await new Promise(resolve => setTimeout(resolve, 800))

      return res.status(403).json({
        success: false,
        error: "Verification failed."
      })
    }

    const timestamp = Date.now().toString()
    const signature = sign(timestamp, req.ip)
    const value = encodeURIComponent(`${timestamp}.${signature}`)
    const secureCookie = process.env.NODE_ENV === "production" ? "; Secure" : ""

    res.setHeader(
      "Set-Cookie",
      `verified=${value}; Path=/; HttpOnly; Max-Age=21600; SameSite=Lax${secureCookie}`
    )

    return res.json({ success: true })
  } catch (err) {
    if (timer) clearTimeout(timer)
    console.error("[VERIFY ERROR]", err)
    return res.status(500).json({ success: false, error: "Server error." })
  }
})

/* =========================
HELPER 404
========================= */
function render404(res) {
  try {
    const file404 = path.join(pagesPath, "404.html")

    if (fs.existsSync(file404)) {
      return res.status(404).type("html").send(renderPage(file404))
    }

    return res.status(404).send("Page not found")
  } catch (err) {
    console.error("[404 ERROR]", err)
    return res.status(404).send("Page not found")
  }
}

/* =========================
HOMEPAGE
========================= */
router.get("/", (req, res) => {
  try {
    const file = path.join(pagesPath, "index.html")

    if (fs.existsSync(file)) {
      return res.type("html").send(renderPage(file))
    }

    return render404(res)
  } catch (err) {
    console.error("[ROUTE ERROR]", err)
    return res.status(500).send("Server error")
  }
})

/* =========================
AUTO ROUTING
========================= */
router.get("/:page", (req, res) => {
  try {
    const page = req.params.page.toLowerCase()

    if (!/^[a-z0-9-]+$/i.test(page)) {
      return render404(res)
    }

    const pageFile = path.join(pagesPath, `${page}.html`)

    if (fs.existsSync(pageFile)) {
      return res.type("html").send(renderPage(pageFile))
    }

    const faucetFile = path.join(faucetPath, `${page}.html`)

    if (fs.existsSync(faucetFile)) {
      if (!frontGateAllows(req, res)) {
        return
      }

      return res.type("html").send(renderPage(faucetFile))
    }

    return render404(res)
  } catch (err) {
    console.error("[ROUTE ERROR]", err)
    return res.status(500).send("Server error")
  }
})

/* =========================
EXPORT
========================= */
module.exports = {
  router,
  isVerified,
  setReputationService,
  setGateIPCacheStatement,
  setAssetHelpers
}
