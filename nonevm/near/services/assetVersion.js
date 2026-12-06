const crypto = require("crypto")
const fs = require("fs")
const path = require("path")

const VERSION_PARAMS = new Set([
  "v",
  "ver",
  "version",
  "cache-bust",
  "cacheBust",
  "timestamp"
])

function isExternalAsset(assetPath) {
  return /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(assetPath)
}

function createAssetHelper({ publicDir, logger = console, hashLength = 12 }) {
  const rootDir = path.resolve(publicDir)
  const cache = new Map()

  function hasTraversal(value) {
    const pathname = String(value || "").split(/[?#]/)[0]
    const pathsToCheck = [pathname]

    try {
      pathsToCheck.push(decodeURIComponent(pathname))
    } catch (_) {}

    return pathsToCheck.some(item =>
      item
        .split("/")
        .some(segment => segment === "..")
    )
  }

  function normalizeAssetPath(assetPath) {
    const value = String(assetPath || "").trim()

    if (!value || isExternalAsset(value)) {
      return null
    }

    if (!value.startsWith("/") || value.includes("\\") || value.includes("\0")) {
      return null
    }

    if (hasTraversal(value)) {
      return null
    }

    let parsed
    try {
      parsed = new URL(value, "http://zalalena.local")
    } catch (_) {
      return null
    }

    if (parsed.pathname.includes("..")) {
      return null
    }

    const filePath = path.resolve(rootDir, `.${parsed.pathname}`)
    const relativePath = path.relative(rootDir, filePath)

    if (
      relativePath.startsWith("..") ||
      path.isAbsolute(relativePath)
    ) {
      return null
    }

    return {
      original: value,
      pathname: parsed.pathname,
      searchParams: parsed.searchParams,
      filePath
    }
  }

  function getHash(assetInfo) {
    let stat

    try {
      stat = fs.statSync(assetInfo.filePath)
    } catch (err) {
      logger.error(`[ASSET VERSION ERROR] Asset not found: ${assetInfo.pathname}`)
      return ""
    }

    if (!stat.isFile()) {
      logger.error(`[ASSET VERSION ERROR] Asset is not a file: ${assetInfo.pathname}`)
      return ""
    }

    const cached = cache.get(assetInfo.filePath)
    const signature = `${stat.mtimeMs}:${stat.size}`

    if (cached && cached.signature === signature) {
      return cached.hash
    }

    try {
      const hash = crypto
        .createHash("sha256")
        .update(fs.readFileSync(assetInfo.filePath))
        .digest("hex")
        .slice(0, hashLength)

      cache.set(assetInfo.filePath, {
        signature,
        hash
      })

      return hash
    } catch (err) {
      logger.error(`[ASSET VERSION ERROR] Failed to hash ${assetInfo.pathname}: ${err.message}`)
      return ""
    }
  }

  function asset(assetPath) {
    const assetInfo = normalizeAssetPath(assetPath)

    if (!assetInfo) {
      logger.error(`[ASSET VERSION ERROR] Invalid asset path: ${assetPath}`)
      return String(assetPath || "")
    }

    const hash = getHash(assetInfo)
    if (!hash) {
      return assetInfo.original
    }

    for (const param of VERSION_PARAMS) {
      assetInfo.searchParams.delete(param)
    }

    assetInfo.searchParams.set("v", hash)
    const query = assetInfo.searchParams.toString()

    return `${assetInfo.pathname}${query ? `?${query}` : ""}`
  }

  return asset
}

module.exports = {
  createAssetHelper
}
