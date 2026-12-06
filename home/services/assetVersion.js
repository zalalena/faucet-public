const crypto = require("crypto")
const fs = require("fs")
const path = require("path")

const VERSION_PARAMS = new Set(["v", "ver", "version", "cache-bust", "cacheBust", "timestamp"])

function isExternalAsset(assetPath) {
  return /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(assetPath)
}

function createAssetHelper({ publicDir, logger = console, hashLength = 12 }) {
  const rootDir = path.resolve(publicDir)
  const cache = new Map()

  function asset(assetPath) {
    const value = String(assetPath || "").trim()

    if (!value || isExternalAsset(value) || !value.startsWith("/") || value.includes("\\") || value.includes("\0")) {
      logger.error(`[HOME ASSET VERSION ERROR] Invalid asset path: ${assetPath}`)
      return value
    }

    const parsed = new URL(value, "http://zalalena.local")
    if (parsed.pathname.split("/").some(segment => segment === "..")) {
      logger.error(`[HOME ASSET VERSION ERROR] Invalid asset path: ${assetPath}`)
      return value
    }

    const filePath = path.resolve(rootDir, `.${parsed.pathname}`)
    const relativePath = path.relative(rootDir, filePath)
    if (relativePath.startsWith("..") || path.isAbsolute(relativePath)) {
      logger.error(`[HOME ASSET VERSION ERROR] Invalid asset path: ${assetPath}`)
      return value
    }

    let stat
    try {
      stat = fs.statSync(filePath)
    } catch (_) {
      logger.error(`[HOME ASSET VERSION ERROR] Asset not found: ${parsed.pathname}`)
      return value
    }

    if (!stat.isFile()) {
      logger.error(`[HOME ASSET VERSION ERROR] Asset is not a file: ${parsed.pathname}`)
      return value
    }

    const signature = `${stat.mtimeMs}:${stat.size}`
    const cached = cache.get(filePath)
    let hash = cached?.signature === signature ? cached.hash : ""

    if (!hash) {
      hash = crypto
        .createHash("sha256")
        .update(fs.readFileSync(filePath))
        .digest("hex")
        .slice(0, hashLength)
      cache.set(filePath, { signature, hash })
    }

    for (const param of VERSION_PARAMS) {
      parsed.searchParams.delete(param)
    }
    parsed.searchParams.set("v", hash)

    return `${parsed.pathname}?${parsed.searchParams.toString()}`
  }

  return asset
}

module.exports = { createAssetHelper }
