"use strict"

const BLANK_ICON = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E"

function sanitizePublicTemplate(html = "") {
  const publicBaseUrl = String(process.env.PUBLIC_BASE_URL || "").replace(/\/+$/, "")
  const value = String(html)
    .replaceAll("https://faucet.zalalena.com", publicBaseUrl)
    .replaceAll("https://aptos-faucet.zalalena.com", publicBaseUrl)
    .replaceAll("https://sui-faucet.zalalena.com", publicBaseUrl)
    .replace(/https:\/\/drive\.zalalena\.com\/[^\s"'<>)]+/g, BLANK_ICON)

  return value.replace(/mailto:faucet@zalalena\.com/gi, "")
}

module.exports = { sanitizePublicTemplate }
