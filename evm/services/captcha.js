const HCAPTCHA_SITEVERIFY_URL = "https://api.hcaptcha.com/siteverify"
const TURNSTILE_SITEVERIFY_URL =
  "https://challenges.cloudflare.com/turnstile/v0/siteverify"
const DEFAULT_CAPTCHA_TIMEOUT_MS = 10000

async function verifyCaptcha({
  fetchFn,
  secret,
  sitekey,
  token,
  remoteIp,
  timeoutMs,
  siteVerifyUrl,
  providerName
}) {
  const params = new URLSearchParams()

  params.append("secret", secret)
  params.append("sitekey", sitekey)
  params.append("response", token)
  params.append("remoteip", remoteIp)

  const controller = new AbortController()
  const timeout = setTimeout(
    () => controller.abort(),
    timeoutMs
  )

  try {
    const verify = await fetchFn(
      siteVerifyUrl,
      {
        method: "POST",
        body: params,
        signal: controller.signal
      }
    )

    if (!verify.ok) {
      throw new Error(
        `${providerName} HTTP ${verify.status}`
      )
    }

    return verify.json()
  } finally {
    clearTimeout(timeout)
  }
}

function verifyHCaptcha({
  fetchFn,
  secret,
  sitekey,
  token,
  remoteIp,
  timeoutMs = DEFAULT_CAPTCHA_TIMEOUT_MS
}) {
  return verifyCaptcha({
    fetchFn,
    secret,
    sitekey,
    token,
    remoteIp,
    timeoutMs,
    siteVerifyUrl: HCAPTCHA_SITEVERIFY_URL,
    providerName: "hCaptcha"
  })
}

function verifyTurnstile({
  fetchFn,
  secret,
  token,
  remoteIp,
  timeoutMs = DEFAULT_CAPTCHA_TIMEOUT_MS
}) {
  return verifyCaptcha({
    fetchFn,
    secret,
    token,
    remoteIp,
    timeoutMs,
    siteVerifyUrl: TURNSTILE_SITEVERIFY_URL,
    providerName: "Turnstile"
  })
}

module.exports = {
  HCAPTCHA_SITEVERIFY_URL,
  TURNSTILE_SITEVERIFY_URL,
  DEFAULT_CAPTCHA_TIMEOUT_MS,
  verifyHCaptcha,
  verifyTurnstile
}
