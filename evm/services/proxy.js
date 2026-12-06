function asArray(value) {
  if (Array.isArray(value)) return value
  if (value && typeof value === "object") return Object.values(value)
  return value ? [value] : []
}

function text(value = "") {
  return String(value || "").trim()
}

function getEnglishName(value) {
  if (!value) return ""
  if (typeof value === "string") return text(value)
  return text(value.names?.en || value.name || value.code)
}

function normalizeLabels(intelligence = {}) {
  const evidence = intelligence.evidence || {}

  return [
    ...asArray(intelligence.categories),
    ...asArray(intelligence.tags),
    ...asArray(evidence.categories),
    ...asArray(evidence.tags),
    ...asArray(evidence.types)
  ]
    .flatMap(item => (
      typeof item === "object" && item
        ? Object.values(item)
        : item
    ))
    .map(item => text(item).toLowerCase())
    .filter(Boolean)
}

function createProxyIntelClient({
  fetchFn,
  token = "",
  enabled = false,
  timeoutMs = 1200,
  retryCount = 1,
  retryDelayMs = 300
}) {
  const apiToken = text(token)
  const isEnabled = !!(enabled && apiToken)
  const attempts = Math.max(0, Math.floor(Number(retryCount) || 0))
  const retryDelay = Math.max(0, Number(retryDelayMs) || 0)

  async function lookupOnce(ip) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)

    try {
      const params = new URLSearchParams({ token: apiToken, returnIp: "true" })
      const response = await fetchFn(
        `https://api.findip.net/${encodeURIComponent(ip)}/?${params}`,
        {
          signal: controller.signal,
          headers: { "user-agent": "faucet-server/2.0" }
        }
      )

      if (!response.ok) throw new Error(`FindIP HTTP ${response.status}`)

      const data = await response.json()
      if (data?.error) {
        throw new Error(data.error?.message || data.message || "FindIP invalid response")
      }

      const traits = data?.traits || {}
      const intelligence = data?.intelligence || {}
      const flags = intelligence.flags || {}
      const risk = intelligence.risk || {}
      const labels = normalizeLabels(intelligence)
      const proxy = !!flags.is_proxy
      const residentialProxy = proxy && labels.some(label =>
        /residential[\s_-]*proxy|proxy[\s_-]*residential/.test(label)
      )

      return {
        org: text(
          traits.autonomous_system_organization ||
          traits.organization ||
          traits.isp
        ),
        provider: text(traits.isp || traits.organization),
        asn: traits.autonomous_system_number || "",
        country: getEnglishName(data?.country),
        countryCode: text(data?.country?.iso_code || data?.country?.code),
        city: getEnglishName(data?.city),
        region: getEnglishName(asArray(data?.subdivisions)[0]),
        proxy,
        residentialProxy,
        proxyType: residentialProxy ? "residential" : (proxy ? "proxy" : ""),
        vpn: !!flags.is_vpn,
        tor: !!flags.is_tor,
        isDatacenter: !!(flags.is_datacenter || flags.is_hosting),
        riskScore: Number.isFinite(Number(risk.score)) ? Number(risk.score) : 0,
        riskLevel: text(risk.level),
        riskVerdict: text(intelligence.summary?.verdict),
        source: "findip",
        findipVerified: true
      }
    } finally {
      clearTimeout(timer)
    }
  }

  async function lookup(ip) {
    if (!isEnabled) return null

    let lastError = null

    for (let attempt = 0; attempt <= attempts; attempt += 1) {
      try {
        return await lookupOnce(ip)
      } catch (err) {
        lastError = err

        if (attempt < attempts && retryDelay > 0) {
          await new Promise(resolve => setTimeout(resolve, retryDelay))
        }
      }
    }

    throw lastError || new Error("FindIP lookup failed")
  }

  return { isEnabled, lookup }
}

module.exports = { createProxyIntelClient }
