const express = require("express")
const path = require("path")
const fs = require("fs")
const crypto = require("crypto")
const ads = require("../../../ads/ads")
const { sanitizePublicTemplate } = require("../../../home/services/publicTemplate")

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
let assetHelper = assetPath => assetPath
let basePath = ""

/* =========================
PATH
========================= */
const viewsPath = path.join(__dirname, "../views")
const sharedLayoutPath = path.join(__dirname, "../../../home/views/layout")

/* =========================
CACHE TEMPLATE
========================= */
const partialCache = {
  header: fs.readFileSync(path.join(sharedLayoutPath, "header.html"), "utf8"),
  footer: fs.readFileSync(path.join(sharedLayoutPath, "footer.html"), "utf8")
}

function setAssetHelper(helper, publicBasePath = "") {
  if (typeof helper === "function") {
    assetHelper = helper
  }
  basePath = String(publicBasePath || "").replace(/\/+$/, "")
}

function appPath(value) {
  const pathValue = String(value || "")
  return basePath && pathValue.startsWith("/") ? `${basePath}${pathValue}` : pathValue
}

function verifiedCookieName() {
  return basePath ? `verified_${basePath.slice(1).replace(/[^a-z0-9_]/gi, "_")}` : "verified"
}

function injectBasePath(html) {
  const value = JSON.stringify(basePath)
  const script = `<script>(function(){const base=${value};window.__BASE_PATH=base;const originalFetch=window.fetch.bind(window);window.fetch=function(input,init){if(typeof input==="string"&&input.startsWith("/")&&!input.startsWith("//")){input=base+input}return originalFetch(input,init)}})()</script>`
  return html.replace("</head>", `${script}</head>`)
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
SIGN
========================= */
function sign(data, ip) {
  return crypto
    .createHmac("sha256", SECRET)
    .update(`${data}|${ip}`)
    .digest("hex")
}

/* =========================
SAFE EQUAL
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
      verifyRate.set(ip, {
        burst,
        rate
      })
    } else {
      verifyRate.delete(ip)
    }
  }
}, 30000)

/* =========================
RATE CHECK
========================= */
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
VERIFIED CHECK
========================= */
function isVerified(req) {
  const ip = req.ip
  const cookie = req.headers.cookie || ""
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${verifiedCookieName()}=([^;]+)`))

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

router.get("/gate-challenge", (req, res) => {
  const sitekey = String(process.env.TURNSTILE_SITEKEY || "").trim()

  if (!sitekey) {
    return res.status(503).json({ success: false, error: "TURNSTILE_SITEKEY_MISSING" })
  }

  return res.json({
    success: true,
    challengeId: crypto.randomUUID(),
    captchaMode: 1,
    sitekey,
    expiresInMs: 5 * 60 * 1000
  })
})

/* =========================
VERIFY PASS
========================= */
router.post("/verify-pass", async (req, res) => {
  let timer = null

  try {
    const ip = req.ip

    if (isVerifyLimited(ip)) {
      await new Promise(resolve => setTimeout(resolve, 300))

      return res.status(429).json({
        success: false,
        error: "Too many attempts"
      })
    }

    const token = req.body?.token

    if (!token) {
      return res.status(400).json({
        success: false,
        error: "Verification failed"
      })
    }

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

    if (!verifyRes.ok) {
      throw new Error(`Turnstile HTTP ${verifyRes.status}`)
    }

    const result = await verifyRes.json()

    if (!result.success) {
      await new Promise(resolve => setTimeout(resolve, 800))

      return res.status(403).json({
        success: false,
        error: "Verification failed"
      })
    }

    const timestamp = Date.now().toString()
    const signature = sign(timestamp, ip)
    const value = encodeURIComponent(`${timestamp}.${signature}`)
    const secureCookie = process.env.NODE_ENV === "production" ? "; Secure" : ""

    res.setHeader(
      "Set-Cookie",
      `${verifiedCookieName()}=${value}; Path=${basePath || "/"}; HttpOnly; Max-Age=21600; SameSite=Lax${secureCookie}`
    )

    return res.json({
      success: true
    })
  } catch (err) {
    if (timer) {
      clearTimeout(timer)
    }

    console.error("[VERIFY ERROR]", err)

    return res.status(500).json({
      success: false,
      error: "Server error"
    })
  }
})

/* =========================
RENDER
========================= */
function renderIndex() {
  let html = sanitizePublicTemplate(fs.readFileSync(path.join(viewsPath, "index.html"), "utf8"))

  html = html.replace("{{HEADER}}", `${partialCache.header}\n\n${ads.render("headerBottom")}`)
  html = html.replace("{{FOOTER}}", `${ads.renderBitmedia()}\n${partialCache.footer}`)
  html = html.replaceAll("{{HCAPTCHA_SITEKEY}}", process.env.HCAPTCHA_SITEKEY)
  html = html.replaceAll("{{NONEVM_CSS}}", appPath("/assets/nonevm.css"))
  html = html.replace(
    /{{\s*asset\(\s*(["'])(.*?)\1\s*\)\s*}}/g,
    (_, quote, assetPath) => appPath(assetHelper(assetPath))
  )

  html = injectBasePath(html)

  return html
}

function render404() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Page Not Found - ZalalenA Faucet</title><meta name="description" content="The page you are looking for does not exist or has been moved."><meta name="robots" content="noindex, follow"><link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600&display=swap" rel="stylesheet"><style>body{margin:0;background:#000;color:#fff;font-family:Poppins,sans-serif}.page-404{max-width:500px;margin:80px auto 0;padding:120px 20px 80px;text-align:center}.clock-404{margin-bottom:30px;display:flex;justify-content:center}.clock{width:90px;height:90px;border:3px solid #facc15;border-radius:50%;position:relative}.clock::after{content:"";position:absolute;width:6px;height:6px;background:#facc15;border-radius:50%;top:50%;left:50%;transform:translate(-50%,-50%)}.hand{position:absolute;bottom:50%;left:50%;transform-origin:bottom;transform:translateX(-50%)}.hour{width:3px;height:22px;background:#fff}.minute{width:2px;height:30px;background:#facc15}.second{width:1px;height:35px;background:#ff4d4d}.page-404 h1{font-size:80px;margin-bottom:10px;color:#facc15}.page-404 h2{font-size:22px;margin-bottom:10px}.page-404 p{color:#9ca3af;font-size:14px;margin-bottom:30px;line-height:1.6}.page-404 a{display:inline-block;padding:14px 30px;background:#facc15;color:#000;border-radius:10px;font-weight:600;transition:.25s;text-decoration:none}.page-404 a:hover{opacity:.85;transform:translateY(-1px)}</style></head><body><div class="page-404"><div class="clock-404"><div class="clock"><div class="hand hour"></div><div class="hand minute"></div><div class="hand second"></div></div></div><h1>404</h1><h2>Page Not Found</h2><p>The page you are trying to access does not exist or has been moved.</p><a href="${appPath("/")}">Back to Home</a></div><script>function updateClock(){const n=new Date(),s=n.getSeconds(),m=n.getMinutes(),h=n.getHours();document.querySelector('.second').style.transform=\`translateX(-50%) rotate(\${s*6}deg)\`;document.querySelector('.minute').style.transform=\`translateX(-50%) rotate(\${m*6+s*.1}deg)\`;document.querySelector('.hour').style.transform=\`translateX(-50%) rotate(\${(h%12)*30+m*.5}deg)\`}setInterval(updateClock,1000);updateClock()</script></body></html>`
}

/* =========================
INDEX
========================= */
router.get("/", (req, res) => {
  return res.type("html").send(renderIndex())
})

router.use((req, res, next) => {
  if (!['GET', 'HEAD'].includes(req.method) || req.path === '/health' || req.path.startsWith('/api/')) return next()
  return res.status(404).type("html").send(render404())
})

/* =========================
EXPORT
========================= */
module.exports = {
  router,
  isVerified,
  setAssetHelper
}
