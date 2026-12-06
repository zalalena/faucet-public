const net = require("net")
const {
  verifyHCaptcha,
  verifyTurnstile
} = require("./captcha")
const {
  createHistoricalService
} = require("./historical")
const {
  createDatacenterService
} = require("./datacenter")
const {
  createAdaptiveService
} = require("./adaptive")
const {
  createProxyIntelClient
} = require("./proxy")

/* =========================
CAPTCHA
========================= */
/* Implementasi CAPTCHA ada di services/captcha.js */

/* =========================
VALIDATION
========================= */
function validateToken(token) {
  return !!token
}

function validateSession(req, isVerified) {
  return isVerified(req)
}

function validateUserAgent(userAgent) {
  return !!(
    userAgent &&
    userAgent.length >= 10 &&
    !userAgent.toLowerCase().includes("bot")
  )
}

function validateWallet(address, isAddress) {
  return !!(
    address &&
    isAddress(address)
  )
}

function parseEnvList(value = "") {
  return String(value || "")
    .split(",")
    .map(item => item.trim())
    .filter(Boolean)
}

function getAllowedOrigins() {
  return parseEnvList(process.env.ALLOWED_ORIGINS)
}

function getHeader(req, name) {
  return req?.headers?.[name.toLowerCase()] || ""
}

function validateOrigin(req) {
  const allowed = getAllowedOrigins()

  if (!allowed.length) {
    return true
  }

  const origin = getHeader(req, "origin")

  if (!origin) {
    return true
  }

  return allowed.includes(origin)
}

function validateReferer(req) {
  const allowed = getAllowedOrigins()

  if (!allowed.length) {
    return true
  }

  const referer = getHeader(req, "referer")

  if (!referer) {
    return true
  }

  return allowed.some(origin =>
    String(referer).startsWith(`${origin}/`) ||
    String(referer) === origin
  )
}

function validateRequest(req) {
  return (
    validateOrigin(req) &&
    validateReferer(req)
  )
}

/* =========================
HELPER
========================= */
function publicErrorCode(err) {
  const msg = String(err?.message || "").toLowerCase()

  if (
    msg.includes("timeout") ||
    msg.includes("network") ||
    msg.includes("socket") ||
    msg.includes("gateway") ||
    msg.includes("missing response") ||
    msg.includes("econn") ||
    msg.includes("etimedout") ||
    msg.includes("429") ||
    msg.includes("503")
  ) {
    return "FAUCET_BUSY"
  }

  return "UNKNOWN_ERROR"
}

/* =========================
SECURITY ENGINE
========================= */
function createSecurityService({
  config,
  statements,
  fetchFn,
  datacenterRegex,
  sleep,
  now,
  todayUTC,
  todayCampaignDate,
  reputation,
  getMonitor
}) {
  const {
    ADDRESS_LOCK_TTL,
    ADDRESS_WINDOW,
    IP_WINDOW,
    MAX_BURST,
    DATACENTER_ALERT_TTL,
    THREAT_DECAY_MS,
    IP_INTEL_CACHE_TTL,
    IP_INTEL_SQLITE_TTL,
    IP_INTEL_PROVIDER_TIMEOUT,
    IP_INTEL_FAILURE_LIMIT,
    IP_INTEL_PROVIDER_COOLDOWN,
    IPINFO_TOKEN,
    FINDIP_TOKEN,
    FINDIP_ENABLED,
    FINDIP_TIMEOUT_MS,
    FINDIP_RETRY_COUNT,
    FINDIP_RETRY_DELAY_MS,
    FINDIP_VERDICT_CACHE_MS,
    FINDIP_UNAVAILABLE_ALERT_COOLDOWN_MS,
    FINDIP_PROXY_MINI_REWARD_LIMIT,
    FINDIP_PROXY_WINDOW_MS,
    FINDIP_PROXY_BLOCK_MS,
    DATACENTER_PROVIDER_WINDOW,
    DATACENTER_PROVIDER_LIMIT,
    MINI_REWARD_DIVISOR = 1000n,
    FAUCET_STATE,
    ATTACK_SCORE_THRESHOLD,
    ATTACK_RECOVERY_SCORE_THRESHOLD,
    CAMPAIGN_WINDOW_MS,
    CAMPAIGN_BURST_WINDOW_MS,
    CAMPAIGN_BURST_LIMIT,
    CAMPAIGN_CONCENTRATION_MIN_REQUESTS,
    CAMPAIGN_CONCENTRATION_RATIO,
    CAMPAIGN_NEW_WALLET_LIMIT,
    CAMPAIGN_INTERVAL_LIMIT_MS,
    CAMPAIGN_INTERVAL_VARIANCE_MS,
    CAMPAIGN_MIN_CONSISTENT_INTERVALS,
    CAMPAIGN_DECAY_INTERVAL_MS,
    ATTACK_STABLE_MS,
    RECOVERY_STABLE_MS,
    ATTACK_TARGETED_DELAY_MS,
    ATTACK_TARGETED_IP_SCORE,
    CAMPAIGN_NOTIFICATION_COOLDOWN_MS,
    CAMPAIGN_INDICATOR_TTL_MS,
    CAMPAIGN_CONFIDENCE_THRESHOLD,
    CAMPAIGN_CONFIDENCE_EMA_ALPHA,
    CAMPAIGN_CONFIDENCE_DECAY_STEP,
    CAMPAIGN_ACTIVE_TTL_MS,
    NETWORK_ADAPTIVE_COOLDOWN_ENABLED,
    NETWORK_ADAPTIVE_WINDOW_MS,
    NETWORK_ADAPTIVE_CLAIM_THRESHOLD,
    NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT,
    NETWORK_ADAPTIVE_DENSE_INTERVAL_MS,
    NETWORK_ADAPTIVE_LEVEL_1_MS,
    NETWORK_ADAPTIVE_LEVEL_2_MS,
    NETWORK_ADAPTIVE_LEVEL_3_MS,
    NETWORK_ADAPTIVE_ESCALATION_RESET_MS,
    NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED,
    NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS,
  } = config

  const RUNTIME_MAP_MAX_ENTRIES =
    Math.max(
      1000,
      Number(process.env.SECURITY_RUNTIME_MAP_MAX_ENTRIES || 50000)
    )

  const {
    stmtCountDatacenterProviderLog,
    stmtInsertThreat,
    stmtUpsertCampaignLog,
    stmtInsertASNLog,
    stmtCountASNLog,
    stmtGetIPCache,
    stmtUpsertIPCache,
    stmtGetProxyIPState,
    stmtUpsertProxyIPState,
    getCampaignLogId,
    stmtGetNetworkAdaptiveState,
    stmtUpsertNetworkAdaptiveState,
    stmtGetNetworkAdaptiveCountryState,
    stmtUpsertNetworkAdaptiveCountryState,
    stmtGetNetworkAdaptiveCountryBlock,
    stmtUpsertNetworkAdaptiveCountryBlock,
    stmtGetRecentSuccessfulNetworkClaims
  } = statements

  const proxyIntel = createProxyIntelClient({
    fetchFn,
    token: FINDIP_TOKEN,
    enabled: FINDIP_ENABLED,
    timeoutMs: FINDIP_TIMEOUT_MS,
    retryCount: FINDIP_RETRY_COUNT,
    retryDelayMs: FINDIP_RETRY_DELAY_MS
  })
  const findIPVerdictCacheMs = Math.max(
    60 * 1000,
    Number(FINDIP_VERDICT_CACHE_MS || 6 * 60 * 60 * 1000)
  )
  const findIPUnavailableAlertCooldownMs = Math.max(
    60 * 1000,
    Number(FINDIP_UNAVAILABLE_ALERT_COOLDOWN_MS || 10 * 60 * 1000)
  )
  const findIPProxyMiniRewardLimit = Math.max(
    1,
    Math.floor(Number(FINDIP_PROXY_MINI_REWARD_LIMIT || 3))
  )
  const findIPProxyWindowMs = Math.max(
    60 * 1000,
    Number(FINDIP_PROXY_WINDOW_MS || 24 * 60 * 60 * 1000)
  )
  const findIPProxyBlockMs = Math.max(
    60 * 1000,
    Number(FINDIP_PROXY_BLOCK_MS || 24 * 60 * 60 * 1000)
  )

  /* =========================
  RUNTIME STATE
  ========================= */
  const addressLocks = new Map()
  const ipRequests = new Map()
  const ipAddressMap = new Map()
  const threatScores = new Map()
  const ipIntelCache = new Map()
  const findIPVerdictCache = new Map()
  const findIPUnavailableAlerts = new Map()
  const ipIntelProviderHealth = new Map()
  const datacenterAlertCooldown = new Map()
  const attackClusters = new Map()
  const campaignIndicatorEvents = new Map()
  const attackDelayByIP = new Map()
  const attackDelayByCampaign = new Map()
  const attackDelayByASN = new Map()
  const attackDelayByProvider = new Map()
  const attackDelayByDatacenter = new Map()
  const attackDelayByWallet = new Map()
  const attackDelayApplied = new Map()
  let campaignRequests = []
  let activeCampaign = null
  let campaignSequence = 0

  let shieldModeUntil = 0
  let attackScore = 0
  let campaignConfidence = 0
  let faucetState = FAUCET_STATE.NORMAL
  let faucetStateChangedAt = Date.now()
  let lastAttackSignalAt = 0

  function trimMap(map, maxEntries = RUNTIME_MAP_MAX_ENTRIES) {
    while (map.size > maxEntries) {
      const firstKey =
        map.keys().next().value

      if (firstKey === undefined) {
        return
      }

      map.delete(firstKey)
    }
  }

  const {
    scoreHistoricalReputationSignal,
    increaseHistoricalReputation,
    recoverHistoricalReputation,
    applyHistoricalReputationDecision,
    recordSuccessfulResidentialClaim
  } = createHistoricalService({
    config,
    statements,
    now,
    trimMap,
    normalizeText,
    normalizeCountryCode,
    normalizeProviderKey,
    notifyHistoricalReputation: payload =>
      safeNotify("notifyHistoricalReputation", payload)
  })

  /* =========================
  MONITOR NOTIFICATION
  ========================= */
  function safeNotify(method, ...args) {
    try {
      const monitor = getMonitor()

      if (typeof monitor?.[method] === "function") {
        monitor[method](...args)
      }
    } catch (err) {
      console.error(`[MONITOR ${method} ERROR]`, err)
    }
  }

  const datacenterService =
    createDatacenterService({
      config: {
        DATACENTER_PROVIDER_WINDOW,
        DATACENTER_PROVIDER_LIMIT
      },
      statements: {
        stmtCountDatacenterProviderLog
      },
      now,
      normalizeProviderKey,
      normalizeCountryCode,
      logThreat,
      safeNotify
    })

/* =========================
THREAT ENGINE
========================= */
  const adaptiveNetwork =
    createAdaptiveService({
      config: {
        NETWORK_ADAPTIVE_COOLDOWN_ENABLED,
        NETWORK_ADAPTIVE_WINDOW_MS,
        NETWORK_ADAPTIVE_CLAIM_THRESHOLD,
        NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT,
        NETWORK_ADAPTIVE_DENSE_INTERVAL_MS,
        NETWORK_ADAPTIVE_LEVEL_1_MS,
        NETWORK_ADAPTIVE_LEVEL_2_MS,
        NETWORK_ADAPTIVE_LEVEL_3_MS,
        NETWORK_ADAPTIVE_ESCALATION_RESET_MS,
        NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED,
        NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS
      },
      statements: {
        stmtGetNetworkAdaptiveState,
        stmtUpsertNetworkAdaptiveState,
        stmtGetNetworkAdaptiveCountryState,
        stmtUpsertNetworkAdaptiveCountryState,
        stmtGetNetworkAdaptiveCountryBlock,
        stmtUpsertNetworkAdaptiveCountryBlock,
        stmtGetRecentSuccessfulNetworkClaims
      },
      now,
      notify: data => safeNotify("notifyAdaptiveNetworkCooldown", data)
    })

function getFaucetStateSnapshot() {
  return {
    state: faucetState,
    attackScore,
    campaignConfidence,
    threshold: ATTACK_SCORE_THRESHOLD,
    confidenceThreshold: CAMPAIGN_CONFIDENCE_THRESHOLD,
    targetedDelayMs: ATTACK_TARGETED_DELAY_MS,
    stateChangedAt: faucetStateChangedAt,
    lastAttackSignalAt,
    activeCampaign: getActiveCampaignSnapshot()
  }
}

function setFaucetState(nextState, reasons = []) {
  if (faucetState === nextState) {
    return
  }

  faucetState = nextState
  faucetStateChangedAt = now()

  console.log("[FAUCET STATE]", {
    state: faucetState,
    attackScore,
    campaignConfidence,
    campaignId: activeCampaign?.id || "",
    targetedDelayMs: ATTACK_TARGETED_DELAY_MS,
    reasons
  })

  safeNotify("notifyFaucetState", {
    state: faucetState,
    attackScore,
    campaignConfidence,
    campaignId: activeCampaign?.id || "",
    reasons,
    targetedDelayMs: ATTACK_TARGETED_DELAY_MS,
    notificationCooldownMs: CAMPAIGN_NOTIFICATION_COOLDOWN_MS
  })

  persistActiveCampaign()
}

function refreshFaucetState(reasons = []) {
  const current = now()

  if (
    faucetState !== FAUCET_STATE.ATTACK &&
    attackScore >= ATTACK_SCORE_THRESHOLD &&
    campaignConfidence >= CAMPAIGN_CONFIDENCE_THRESHOLD
  ) {
    setFaucetState(FAUCET_STATE.ATTACK, reasons)
    return
  }

  if (
    faucetState === FAUCET_STATE.ATTACK &&
    attackScore <= ATTACK_RECOVERY_SCORE_THRESHOLD &&
    current - lastAttackSignalAt >= ATTACK_STABLE_MS
  ) {
    setFaucetState(FAUCET_STATE.RECOVERY, reasons)
    return
  }

  if (
    faucetState === FAUCET_STATE.RECOVERY &&
    attackScore <= 0 &&
    current - lastAttackSignalAt >= RECOVERY_STABLE_MS &&
    current - faucetStateChangedAt >= RECOVERY_STABLE_MS
  ) {
    setFaucetState(FAUCET_STATE.NORMAL, reasons)
  }
}

function increaseAttackScore(points, reasons = []) {
  if (points <= 0) {
    return attackScore
  }

  attackScore += points
  lastAttackSignalAt = now()

  console.log("[ATTACK SCORE]", {
    attackScore,
    points,
    reasons
  })

  refreshFaucetState(reasons)
  return attackScore
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value))
}

/* =========================
CAMPAIGN ENGINE
========================= */
function updateCampaignConfidence(rawConfidence) {
  const raw =
    clamp(Math.round(Number(rawConfidence || 0)), 0, 100)

  if (campaignConfidence <= 0) {
    campaignConfidence = raw
    return campaignConfidence
  }

  const alpha =
    clamp(CAMPAIGN_CONFIDENCE_EMA_ALPHA, 0.05, 1)

  campaignConfidence =
    Math.round(
      campaignConfidence * (1 - alpha) +
      raw * alpha
    )

  return campaignConfidence
}

function normalizeCampaignKey(value = "") {
  return String(value || "unknown")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "unknown"
}

function getCampaignFingerprint(record = {}) {
  return [
    record.network,
    record.country,
    record.provider,
    record.asn
  ].map(normalizeCampaignKey).join(":")
}

function getActiveCampaignId() {
  return activeCampaign?.id || ""
}

function getActiveCampaignSnapshot() {
  if (!activeCampaign) {
    return null
  }

  return {
    id: activeCampaign.id,
    fingerprint: activeCampaign.fingerprint,
    country: activeCampaign.country,
    provider: activeCampaign.provider,
    asn: activeCampaign.asn,
    startedAt: activeCampaign.startedAt,
    updatedAt: activeCampaign.updatedAt,
    uniqueWallets: activeCampaign.wallets.size,
    uniqueIPs: activeCampaign.ips.size
  }
}

function persistActiveCampaign() {
  if (!activeCampaign) {
    return
  }

  try {
    stmtUpsertCampaignLog.run(
      activeCampaign.id,
      activeCampaign.fingerprint,
      activeCampaign.country,
      activeCampaign.provider,
      activeCampaign.asn,
      activeCampaign.startedAt,
      activeCampaign.updatedAt,
      faucetState,
      attackScore,
      campaignConfidence,
      activeCampaign.wallets.size,
      activeCampaign.ips.size
    )
  } catch (err) {
    console.error("[CAMPAIGN LOG ERROR]", err)
  }
}

function createCampaignId() {
  const prefix =
    `CAM-${todayCampaignDate()}`

  while (true) {
    campaignSequence += 1

    const campaignId =
      `${prefix}-${String(campaignSequence).padStart(2, "0")}`

    const existing =
      getCampaignLogId(campaignId)

    if (!existing) {
      return campaignId
    }
  }
}

function parseCampaignFingerprint(fingerprint = "") {
  const parts = String(fingerprint || "")
    .split(":")
    .map(value => value || "unknown")

  if (parts.length >= 4) {
    return {
      country: parts[1] || "unknown",
      provider: parts[2] || "unknown",
      asn: parts[3] || "unknown"
    }
  }

  return {
    country: parts[0] || "unknown",
    provider: parts[1] || "unknown",
    asn: parts[2] || "unknown"
  }
}

function updateActiveCampaign({
  fingerprint,
  record,
  confidence
}) {
  const current = now()

  if (
    activeCampaign &&
    (
      current - activeCampaign.updatedAt > CAMPAIGN_ACTIVE_TTL_MS ||
      (
        fingerprint &&
        activeCampaign.fingerprint !== fingerprint &&
        confidence >= CAMPAIGN_CONFIDENCE_THRESHOLD
      )
    )
  ) {
    activeCampaign = null
  }

  if (
    !activeCampaign &&
    fingerprint &&
    confidence >= CAMPAIGN_CONFIDENCE_THRESHOLD
  ) {
    const parsed =
      parseCampaignFingerprint(fingerprint)

    activeCampaign = {
      id: createCampaignId(),
      fingerprint,
      country: record.country || parsed.country,
      provider: record.provider || parsed.provider,
      asn: record.asn || parsed.asn,
      startedAt: current,
      updatedAt: current,
      wallets: new Set(),
      ips: new Set()
    }
  }

  if (!activeCampaign) {
    return ""
  }

  activeCampaign.updatedAt = current
  activeCampaign.wallets.add(record.address)
  activeCampaign.ips.add(record.ip)
  persistActiveCampaign()

  return activeCampaign.id
}

function canScoreCampaignIndicator(label, fingerprint, current) {
  const key =
    `${label}:${fingerprint || "global"}`

  const last =
    campaignIndicatorEvents.get(key) || 0

  if (last && current - last < CAMPAIGN_INDICATOR_TTL_MS) {
    return false
  }

  campaignIndicatorEvents.set(key, current)
  return true
}

function cleanupCampaignIndicatorEvents(current) {
  for (const [key, timestamp] of campaignIndicatorEvents) {
    if (current - timestamp > CAMPAIGN_INDICATOR_TTL_MS * 2) {
      campaignIndicatorEvents.delete(key)
    }
  }
}

function pruneCampaignRequests(current) {
  campaignRequests = campaignRequests.filter(
    item => current - item.time < CAMPAIGN_WINDOW_MS
  )

  return campaignRequests
}

function topConcentration(records, key) {
  const counts = new Map()

  for (const record of records) {
    const value = String(record[key] || "").trim()

    if (!value) {
      continue
    }

    counts.set(value, (counts.get(value) || 0) + 1)
  }

  let topValue = ""
  let topCount = 0

  for (const [value, count] of counts) {
    if (count > topCount) {
      topValue = value
      topCount = count
    }
  }

  return {
    value: topValue,
    count: topCount,
    ratio: records.length ? topCount / records.length : 0
  }
}

function topCompositeConcentration(records, keys) {
  const counts = new Map()

  for (const record of records) {
    const values =
      keys.map(key => String(record[key] || "").trim())

    if (values.some(value => !value)) {
      continue
    }

    const value =
      values.map(normalizeCampaignKey).join(":")

    counts.set(value, (counts.get(value) || 0) + 1)
  }

  let topValue = ""
  let topCount = 0

  for (const [value, count] of counts) {
    if (count > topCount) {
      topValue = value
      topCount = count
    }
  }

  return {
    value: topValue,
    count: topCount,
    ratio: records.length ? topCount / records.length : 0
  }
}

function hasConsistentIntervals(records) {
  if (records.length < CAMPAIGN_MIN_CONSISTENT_INTERVALS + 1) {
    return false
  }

  const recent =
    records.slice(-(CAMPAIGN_MIN_CONSISTENT_INTERVALS + 1))

  const intervals = []

  for (let i = 1; i < recent.length; i += 1) {
    intervals.push(recent[i].time - recent[i - 1].time)
  }

  const min = Math.min(...intervals)
  const max = Math.max(...intervals)

  return (
    max <= CAMPAIGN_INTERVAL_LIMIT_MS &&
    max - min <= CAMPAIGN_INTERVAL_VARIANCE_MS
  )
}

function addCampaignIndicator(
  indicators,
  label,
  points,
  detail = "",
  fingerprint = "",
  current = now()
) {
  if (!canScoreCampaignIndicator(label, fingerprint, current)) {
    return
  }

  indicators.push({
    label,
    points,
    detail,
    fingerprint
  })
}

function trackCampaignRequest({
  ip,
  network,
  intel,
  address,
  cluster,
  isUnknownBurst
}) {
  const current = now()
  const provider =
    intel.datacenterProvider ||
    intel.provider ||
    intel.org ||
    ""

  const records = pruneCampaignRequests(current)
  const previous = records[records.length - 1]

  records.push({
    time: current,
    ip,
    network,
    address,
    country: intel.country || intel.countryCode || "",
    provider,
    asn: intel.asn || ""
  })

  const currentFingerprint =
    getCampaignFingerprint(records[records.length - 1])
  const indicators = []
  const burstCount =
    records.filter(
      item => current - item.time < CAMPAIGN_BURST_WINDOW_MS
    ).length
  const composite =
    topCompositeConcentration(
      records,
      ["network", "country", "provider", "asn"]
    )

  if (burstCount >= CAMPAIGN_BURST_LIMIT) {
    addCampaignIndicator(
      indicators,
      "Burst",
      4,
      `requests=${burstCount}`,
      composite.value || currentFingerprint,
      current
    )
  }

  if (records.length >= CAMPAIGN_CONCENTRATION_MIN_REQUESTS) {
    const providerTop = topConcentration(records, "provider")
    const asn = topConcentration(records, "asn")

    if (composite.ratio >= CAMPAIGN_CONCENTRATION_RATIO) {
      addCampaignIndicator(
        indicators,
        "Country Burst",
        3,
        `${composite.value}:${composite.count}`,
        composite.value,
        current
      )
    }

    if (providerTop.ratio >= CAMPAIGN_CONCENTRATION_RATIO) {
      addCampaignIndicator(
        indicators,
        "Provider Burst",
        2,
        `${providerTop.value}:${providerTop.count}`,
        normalizeCampaignKey(providerTop.value),
        current
      )
    }

    if (asn.ratio >= CAMPAIGN_CONCENTRATION_RATIO) {
      addCampaignIndicator(
        indicators,
        "ASN Burst",
        2,
        `${asn.value}:${asn.count}`,
        normalizeCampaignKey(asn.value),
        current
      )
    }
  }

  const walletCount =
    new Set(records.map(item => item.address)).size

  if (walletCount >= CAMPAIGN_NEW_WALLET_LIMIT) {
    addCampaignIndicator(
      indicators,
      "New Wallet Burst",
      3,
      `wallets=${walletCount}`,
      composite.value || currentFingerprint,
      current
    )
  }

  if (
    previous &&
    current - previous.time < CAMPAIGN_INTERVAL_LIMIT_MS
  ) {
    addCampaignIndicator(
      indicators,
      "Fast Interval",
      3,
      `interval=${current - previous.time}ms`,
      currentFingerprint,
      current
    )
  }

  if (hasConsistentIntervals(records)) {
    addCampaignIndicator(
      indicators,
      "Consistent Interval",
      3,
      "",
      composite.value || currentFingerprint,
      current
    )
  }

  if (isUnknownBurst) {
    addCampaignIndicator(
      indicators,
      "Unknown Provider Burst",
      2,
      "",
      currentFingerprint,
      current
    )
  }

  if (
    cluster &&
    cluster.wallets >= 5 &&
    cluster.ips >= 5
  ) {
    addCampaignIndicator(
      indicators,
      "Attack Cluster",
      4,
      `wallets=${cluster.wallets},ips=${cluster.ips}`,
      currentFingerprint,
      current
    )
  }

  const aggressionConfidence =
    Math.min(
      40,
      Math.round((burstCount / CAMPAIGN_BURST_LIMIT) * 40)
    )

  const concentrationConfidence =
    records.length >= CAMPAIGN_CONCENTRATION_MIN_REQUESTS
      ? Math.round(composite.ratio * 35)
      : 0

  const walletConfidence =
    Math.min(
      15,
      Math.round((walletCount / CAMPAIGN_NEW_WALLET_LIMIT) * 15)
    )

  const intervalConfidence =
    previous &&
    current - previous.time < CAMPAIGN_INTERVAL_LIMIT_MS
      ? 10
      : 0

  const rawCampaignConfidence =
    Math.min(
      100,
      aggressionConfidence +
      concentrationConfidence +
      walletConfidence +
      intervalConfidence
    )

  updateCampaignConfidence(rawCampaignConfidence)

  const campaignFingerprint =
    composite.value || currentFingerprint

  const campaignId =
    updateActiveCampaign({
      fingerprint: campaignFingerprint,
      record: records[records.length - 1],
      confidence: campaignConfidence
    })

  const points =
    indicators.reduce((total, item) => total + item.points, 0)

  if (points > 0) {
    increaseAttackScore(
      points,
      indicators.map(item => item.label)
    )
  } else {
    refreshFaucetState()
  }

  return {
    points,
    indicators,
    campaignId,
    campaignConfidence
  }
}

function attackDelayKeys({
  ip,
  network,
  intel,
  address,
  trigger
}) {
  const provider =
    intel.datacenterProvider ||
    intel.provider ||
    intel.org ||
    ""

  const keys = [
    ["ip", ip, attackDelayByIP, "IP"],
    ["wallet", address, attackDelayByWallet, "Wallet"]
  ]

  if (
    activeCampaign &&
    (
      activeCampaign.ips.has(ip) ||
      activeCampaign.wallets.has(address)
    )
  ) {
    keys.push([
      "campaign",
      activeCampaign.id,
      attackDelayByCampaign,
      trigger?.reason || "Campaign"
    ])
  }

  if (intel.isDatacenter && datacenterService.isDatacenterPolicyActive()) {
    keys.push(
      ["asn", intel.asn, attackDelayByASN, "Datacenter ASN"],
      ["provider", provider, attackDelayByProvider, "Datacenter provider"],
      [
        "datacenter",
        `${network}:${intel.datacenterProviderKey || getDatacenterProviderKey(provider)}`,
        attackDelayByDatacenter,
        "Datacenter"
      ]
    )
  }

  return keys
    .filter(([, value]) => value)
    .map(([type, value, cache, reason]) => ({
      type,
      key: String(value),
      cache,
      reason
    }))
}

function getTargetedAttackDelay({
  ip,
  network,
  intel,
  address,
  trigger
}) {
  const current =
    now()

  for (const item of attackDelayKeys({
    ip,
    network,
    intel,
    address,
    trigger
  })) {
    const until =
      item.cache.get(item.key) || 0

    if (until <= current) {
      item.cache.delete(item.key)
      continue
    }

    const remainingMs =
      until - current

    return {
      type: item.type,
      reason: trigger?.reason || item.reason,
      trigger: trigger?.type || item.type,
      remainingMs,
      cooldown: Math.ceil(remainingMs / 60000),
      nextClaimAt: until,
      targetedDelayMs: ATTACK_TARGETED_DELAY_MS,
      faucetState
    }
  }

  return null
}

function getTargetedAttackTrigger({
  ip,
  intel,
  address
}) {
  if (faucetState !== FAUCET_STATE.ATTACK) {
    return null
  }

  const threatScore =
    getThreatScore(ip)

  if (threatScore >= ATTACK_TARGETED_IP_SCORE) {
    return {
      type: "ip-threat",
      reason: "IP threat",
      key: ip,
      score: threatScore
    }
  }

  if (
    activeCampaign &&
    activeCampaign.ips.has(ip)
  ) {
    return {
      type: "campaign-ip",
      reason: "Campaign IP",
      key: `${activeCampaign.id}:${ip}`,
      campaignId: activeCampaign.id
    }
  }

  if (
    activeCampaign &&
    activeCampaign.wallets.has(address)
  ) {
    return {
      type: "campaign-wallet",
      reason: "Campaign wallet",
      key: `${activeCampaign.id}:${address}`,
      campaignId: activeCampaign.id
    }
  }

  if (intel.isDatacenter && datacenterService.isDatacenterPolicyActive()) {
    return {
      type: "datacenter",
      reason: "Datacenter",
      key: intel.datacenterProviderKey ||
        intel.datacenterProvider ||
        intel.provider ||
        intel.org ||
        intel.asn ||
        "unknown"
    }
  }

  return null
}

function shouldApplyTargetedAttackDelay({
  ip,
  intel,
  address
}) {
  return !!getTargetedAttackTrigger({
    ip,
    intel,
    address
  })
}

function applyTargetedAttackDelay({
  ip,
  network,
  intel,
  address
}) {
  if (!ATTACK_TARGETED_DELAY_MS) {
    return null
  }

  const trigger =
    getTargetedAttackTrigger({
      ip,
      intel,
      address
    })

  if (!trigger) {
    return null
  }

  const appliedKey =
    `${faucetStateChangedAt}:${trigger.type}:${trigger.key}`

  if (attackDelayApplied.has(appliedKey)) {
    return null
  }

  const until =
    now() + ATTACK_TARGETED_DELAY_MS

  attackDelayApplied.set(appliedKey, until)
  trimMap(attackDelayApplied)

  for (const item of attackDelayKeys({
    ip,
    network,
    intel,
    address,
    trigger
  })) {
    item.cache.set(item.key, until)
  }

  return getTargetedAttackDelay({
    ip,
    network,
    intel,
    address,
    trigger
  })
}

/* =========================
PROVIDER DETECTION
========================= */
function normalizeProviderKey(value = "") {
  return String(value || "unknown")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "unknown"
}

function getDatacenterProviderKey(value = "") {
  return datacenterService.getDatacenterProviderKey(value)
}

function normalizeLookupIP(ip = "") {
  const value = String(ip || "").trim()

  if (value.startsWith("::ffff:")) {
    return value.replace("::ffff:", "")
  }

  return value
}

/* =========================
IP INTELLIGENCE
========================= */
function normalizeASN(value = "") {
  const text = String(value || "").trim()

  if (!text) {
    return ""
  }

  const match = text.match(/AS\d+/i) || text.match(/\b\d+\b/)

  if (!match) {
    return text
  }

  const asn = String(match[0]).toUpperCase()

  return asn.startsWith("AS") ? asn : `AS${asn}`
}

const countryDisplayNames =
  typeof Intl !== "undefined" && Intl.DisplayNames
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null

function normalizeCountryCode(value = "") {
  const code = String(value || "").trim().toUpperCase()

  return /^[A-Z]{2}$/.test(code) ? code : ""
}

function countryNameFromCode(code = "") {
  const countryCode = normalizeCountryCode(code)

  if (!countryCode || !countryDisplayNames) {
    return ""
  }

  try {
    const name = countryDisplayNames.of(countryCode)

    return name && name !== countryCode ? name : ""
  } catch (_) {
    return ""
  }
}

function normalizeCountry(raw = {}) {
  const explicitCode =
    normalizeCountryCode(raw.countryCode || raw.country_code)

  const rawCountry =
    String(raw.country || raw.countryName || raw.country_name || "")
      .trim()

  const countryCode =
    explicitCode ||
    normalizeCountryCode(rawCountry)

  const country =
    countryNameFromCode(countryCode) ||
    (
      normalizeCountryCode(rawCountry)
        ? ""
        : rawCountry
    )

  return {
    country,
    countryCode
  }
}

function normalizeText(value = "") {
  return String(value || "")
    .trim()
    .replace(/\s+/g, " ")
}

function escapeRegExp(value = "") {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function buildIPIntel(raw = {}, source = "unknown") {
  const asn = normalizeASN(raw.asn)
  const rawOrg = normalizeText(raw.org || raw.provider || raw.isp)
  const org =
    asn
      ? rawOrg.replace(new RegExp(`^${escapeRegExp(asn)}\\s+`, "i"), "").trim()
      : rawOrg
  const {
    country,
    countryCode
  } = normalizeCountry(raw)
  const city = normalizeText(raw.city)
  const region = normalizeText(raw.region || raw.regionName)
  const provider = normalizeText(raw.provider || org)
  const lookupText = `${org} ${asn}`
  const datacenterMatch = lookupText.match(datacenterRegex)
  const datacenterProvider = datacenterMatch?.[0] || ""

  return {
    org,
    asn,
    country,
    countryCode,
    city,
    region,
    provider,
    datacenter: !!(raw.isDatacenter || datacenterMatch),
    vpn: !!raw.vpn,
    proxy: !!raw.proxy,
    residentialProxy: !!raw.residentialProxy,
    proxyType: normalizeText(raw.proxyType),
    riskScore: Number(raw.riskScore || 0),
    riskLevel: normalizeText(raw.riskLevel),
    riskVerdict: normalizeText(raw.riskVerdict),
    findipVerified: !!raw.findipVerified,
    findipUnavailable: !!raw.findipUnavailable,
    isDatacenter: !!(raw.isDatacenter || datacenterMatch),
    datacenterProvider,
    datacenterProviderKey: getDatacenterProviderKey(datacenterProvider),
    source,
    lookupFailed: false
  }
}

function isValidIPIntel(intel) {
  return !!(
    intel &&
    (
      intel.findipVerified ||
      intel.org ||
      intel.asn
    )
  )
}

function getIPIntelProviderState(provider) {
  const state =
    ipIntelProviderHealth.get(provider) || {
      failures: 0,
      disabledUntil: 0
    }

  if (state.disabledUntil && now() >= state.disabledUntil) {
    state.failures = 0
    state.disabledUntil = 0
    ipIntelProviderHealth.set(provider, state)
  }

  return state
}

function isIPIntelProviderAvailable(provider) {
  return !getIPIntelProviderState(provider).disabledUntil
}

function markIPIntelProviderSuccess(provider) {
  ipIntelProviderHealth.set(provider, {
    failures: 0,
    disabledUntil: 0
  })
}

function markIPIntelProviderFailure(provider, err) {
  const state = getIPIntelProviderState(provider)
  const failures = state.failures + 1
  const disabledUntil =
    failures >= IP_INTEL_FAILURE_LIMIT
      ? now() + IP_INTEL_PROVIDER_COOLDOWN
      : 0

  ipIntelProviderHealth.set(provider, {
    failures,
    disabledUntil
  })

  console.error(
    "[IP INTEL PROVIDER ERROR]",
    provider,
    err?.message || err
  )
}

async function fetchJsonWithTimeout(url, provider) {
  const controller = new AbortController()
  const timer = setTimeout(
    () => controller.abort(),
    IP_INTEL_PROVIDER_TIMEOUT
  )

  try {
    const response = await fetchFn(url, {
      signal: controller.signal,
      headers: {
        "user-agent": "faucet-server/2.0"
      }
    })

    if (!response.ok) {
      throw new Error(`${provider} HTTP ${response.status}`)
    }

    return response.json()
  } finally {
    clearTimeout(timer)
  }
}

const IP_INTEL_PROVIDERS = [
  {
    name: "findip",
    isConfigured() {
      return proxyIntel.isEnabled
    },
    async lookup(ip) {
      const intel = await proxyIntel.lookup(ip)
      if (!intel) throw new Error("FindIP is not configured")
      return buildIPIntel(intel, "findip")
    }
  },
  {
    name: "ipinfo",
    async lookup(ip) {
      const suffix =
        IPINFO_TOKEN
          ? `?token=${encodeURIComponent(IPINFO_TOKEN)}`
          : ""
      const data =
        await fetchJsonWithTimeout(
          `https://ipinfo.io/${encodeURIComponent(ip)}/json${suffix}`,
          "ipinfo"
        )

      if (data.error) {
        throw new Error(data.error?.message || "ipinfo invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn || data.org,
        countryCode: data.country,
        city: data.city,
        region: data.region
      }, "ipinfo")
    }
  },
  {
    name: "ipapi",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
          "ipapi"
        )

      if (data.error) {
        throw new Error(data.reason || "ipapi invalid response")
      }

      return buildIPIntel({
        org: data.org,
        asn: data.asn,
        country: data.country_name,
        countryCode: data.country_code || data.country,
        city: data.city,
        region: data.region
      }, "ipapi")
    }
  },
  {
    name: "ipwhois",
    async lookup(ip) {
      const data =
        await fetchJsonWithTimeout(
          `https://ipwho.is/${encodeURIComponent(ip)}`,
          "ipwhois"
        )

      if (data.success === false) {
        throw new Error(data.message || "ipwhois invalid response")
      }

      return buildIPIntel({
        org: data.connection?.org || data.connection?.isp,
        asn: data.connection?.asn,
        country: data.country,
        countryCode: data.country_code,
        city: data.city,
        region: data.region
      }, "ipwhois")
    }
  },
  {
    name: "ipregistry",
    isConfigured() {
      return !!(
        process.env.IPREGISTRY_KEY ||
        process.env.IPREGISTRY_API_KEY
      )
    },
    async lookup(ip) {
      const key = process.env.IPREGISTRY_KEY || process.env.IPREGISTRY_API_KEY
      const data =
        await fetchJsonWithTimeout(
          `https://api.ipregistry.co/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}`,
          "ipregistry"
        )

      if (data.code || data.message) {
        throw new Error(data.message || "ipregistry invalid response")
      }

      return buildIPIntel({
        org:
          data.connection?.organization ||
          data.company?.name ||
          data.carrier?.name,
        asn: data.connection?.asn,
        country:
          data.location?.country?.name ||
          data.location?.country?.code,
        countryCode: data.location?.country?.code,
        city: data.location?.city,
        region:
          data.location?.region?.name ||
          data.location?.region?.code
      }, "ipregistry")
    }
  }
]

function getIPIntelProviderOrder() {
  return IP_INTEL_PROVIDERS
}

function getCachedFindIPVerdict(cacheKey) {
  const cached = findIPVerdictCache.get(cacheKey)

  if (!cached) return null

  if (now() - cached.time >= findIPVerdictCacheMs) {
    findIPVerdictCache.delete(cacheKey)
    return null
  }

  return cached.data
}

function cacheFindIPVerdict(cacheKey, intel) {
  if (!intel?.findipVerified) return

  findIPVerdictCache.set(cacheKey, {
    data: intel,
    time: now()
  })
  trimMap(findIPVerdictCache)
}

function intelFromSQLiteRow(row) {
  return buildIPIntel({
    org: row.org,
    asn: row.asn,
    country: row.country,
    countryCode: row.country_code,
    city: row.city,
    region: row.region,
    provider: row.provider
  }, row.source || "sqlite")
}

function logIPIntelLookup(info) {
  console.log("[IP INTEL]", {
    provider: info.provider || "",
    source: info.source || "",
    memoryCache: !!info.memoryCache,
    sqliteCache: !!info.sqliteCache,
    fallback: info.fallback || "",
    lookupTime: `${info.lookupTime || 0}ms`
  })
}

function getFindIPProxyState(ip) {
  try {
    return stmtGetProxyIPState?.get(ip) || null
  } catch (err) {
    console.error("[FINDIP PROXY STATE READ ERROR]", err)
    return null
  }
}

function saveFindIPProxyState({ ip, miniClaims, windowStartedAt, blockedUntil, intel }) {
  try {
    stmtUpsertProxyIPState?.run(
      ip, miniClaims, windowStartedAt, now(), blockedUntil,
      intel.source || "findip",
      intel.proxyType || (intel.residentialProxy ? "residential" : "proxy"),
      Number(intel.riskScore || 0), now()
    )
  } catch (err) {
    console.error("[FINDIP PROXY STATE WRITE ERROR]", err)
  }
}

function notifyFindIPProxy({ type, ip, network, intel, miniClaims, blockedUntil = 0 }) {
  safeNotify("notifyThreat", {
    type, ip, network,
    detail: intel.residentialProxy ? "FindIP residential proxy" : "FindIP proxy",
    provider: intel.provider || intel.org || "",
    asn: intel.asn || "",
    country: intel.country || intel.countryCode || "",
    city: intel.city || "",
    risk: intel.riskScore || 0,
    proxyType: intel.proxyType || "proxy",
    miniClaims,
    miniRewardLimit: findIPProxyMiniRewardLimit,
    cooldownUntil: blockedUntil
  })
}

function checkFindIPProxyPolicy({ ip, network, intel }) {
  if (!proxyIntel.isEnabled || !intel.findipVerified || !intel.proxy) {
    return { blocked: false }
  }

  const current = now()
  const previous = getFindIPProxyState(ip)
  const previousBlockedUntil = Number(previous?.blocked_until || 0)
  const resetWindow =
    !previous ||
    (previousBlockedUntil > 0 && previousBlockedUntil <= current) ||
    current - Number(previous?.window_started_at || 0) >= findIPProxyWindowMs
  const windowStartedAt = resetWindow ? current : Number(previous.window_started_at)
  const miniClaims = resetWindow ? 0 : Number(previous?.mini_claims || 0)

  if (previousBlockedUntil > current) {
    saveFindIPProxyState({ ip, miniClaims, windowStartedAt, blockedUntil: previousBlockedUntil, intel })
    logThreat(ip, network, "findip-proxy-blocked", `until=${previousBlockedUntil}`)
    notifyFindIPProxy({ type: "findip-proxy-blocked", ip, network, intel, miniClaims, blockedUntil: previousBlockedUntil })
    return {
      blocked: true,
      code: "PROXY_BLOCKED",
      statusCode: 200,
      extra: {
        cooldown: Math.ceil((previousBlockedUntil - current) / 60000),
        cooldownMs: previousBlockedUntil - current,
        nextClaimAt: previousBlockedUntil
      }
    }
  }

  if (miniClaims >= findIPProxyMiniRewardLimit) {
    const blockedUntil = current + findIPProxyBlockMs
    saveFindIPProxyState({ ip, miniClaims, windowStartedAt, blockedUntil, intel })
    logThreat(ip, network, "findip-proxy-blocked", `until=${blockedUntil}`)
    notifyFindIPProxy({ type: "findip-proxy-blocked", ip, network, intel, miniClaims, blockedUntil })
    return {
      blocked: true,
      code: "PROXY_BLOCKED",
      statusCode: 200,
      extra: {
        cooldown: Math.ceil(findIPProxyBlockMs / 60000),
        cooldownMs: findIPProxyBlockMs,
        nextClaimAt: blockedUntil
      }
    }
  }

  saveFindIPProxyState({ ip, miniClaims, windowStartedAt, blockedUntil: 0, intel })
  logThreat(ip, network, "findip-proxy-detected", `mini=${miniClaims}/${findIPProxyMiniRewardLimit}`)
  notifyFindIPProxy({ type: "findip-proxy-detected", ip, network, intel, miniClaims })
  return { blocked: false }
}

function notifyFindIPUnavailable({ ip, network, intel }) {
  if (!proxyIntel.isEnabled || !intel.findipUnavailable) {
    return
  }

  const current = now()
  const alertKey = `${network}:findip-unavailable`
  const lastAlertAt = Number(findIPUnavailableAlerts.get(alertKey) || 0)

  if (current - lastAlertAt < findIPUnavailableAlertCooldownMs) return

  findIPUnavailableAlerts.set(alertKey, current)
  trimMap(findIPUnavailableAlerts)
  logThreat(ip, network, "findip-verification-unavailable", `fallback=${intel.source || "none"}`)
  safeNotify("notifyThreat", {
    type: "findip-verification-unavailable",
    ip,
    network,
    detail: "FindIP did not return a proxy verdict; claim continued with fallback intelligence",
    provider: intel.provider || intel.org || "",
    asn: intel.asn || "",
    country: intel.country || intel.countryCode || "",
    city: intel.city || "",
    intelSource: intel.source || "none",
    findipStatus: "Unavailable — fallback active"
  })
}

function recordSuccessfulFindIPProxyClaim({ ip, intel }) {
  if (!proxyIntel.isEnabled || !intel.findipVerified || !intel.proxy) return
  const current = now()
  const previous = getFindIPProxyState(ip)
  const previousBlockedUntil = Number(previous?.blocked_until || 0)
  const resetWindow =
    !previous ||
    (previousBlockedUntil > 0 && previousBlockedUntil <= current) ||
    current - Number(previous?.window_started_at || 0) >= findIPProxyWindowMs
  const miniClaims = (resetWindow ? 0 : Number(previous?.mini_claims || 0)) + 1
  saveFindIPProxyState({
    ip,
    miniClaims,
    windowStartedAt: resetWindow ? current : Number(previous.window_started_at),
    blockedUntil: 0,
    intel
  })
}
function getDatacenterCountryKey(intel = {}) {
  return datacenterService.getDatacenterCountryKey(intel)
}

function buildDatacenterLimitKey(network, intel = {}, datacenterProvider = "") {
  return datacenterService.buildDatacenterLimitKey(
    network,
    intel,
    datacenterProvider
  )
}

function getDatacenterLimitInfo(network, intel) {
  return datacenterService.getDatacenterLimitInfo(network, intel)
}

function isDatacenterPolicyActive() {
  return datacenterService.isDatacenterPolicyActive()
}

function getDatacenterProviderCount(datacenterLimitKey, network) {
  return datacenterService.getDatacenterProviderCount(
    datacenterLimitKey,
    network
  )
}

function isDatacenterProviderLimited(datacenterLimitKey, network) {
  return datacenterService.isDatacenterProviderLimited(
    datacenterLimitKey,
    network
  )
}

function notifyDatacenterFaucetDisabled({
  ip,
  network,
  intel
}) {
  return datacenterService.notifyDatacenterFaucetDisabled({
    ip,
    network,
    intel
  })
}

/* =========================
DATACENTER DETECTION
========================= */
function handleDatacenterRequest({
  ip,
  network,
  intel,
  datacenterProvider,
  datacenterLimitKey
}) {
  return datacenterService.handleDatacenterRequest({
    ip,
    network,
    intel,
    datacenterProvider,
    datacenterLimitKey
  })
}

/* =========================
ANTI ABUSE
========================= */
async function processResidentialRequest({
  rawIP,
  ip,
  network,
  intel,
  address
}) {
  const cluster =
    trackAttackCluster(
      intel.org || "unknown",
      intel.city || "unknown",
      ip,
      address
    )

  if (
    cluster.wallets >= 5 &&
    cluster.ips >= 5
  ) {
    updateCampaignConfidence(90)

    const clusterFingerprint =
      getCampaignFingerprint({
        network,
        country: intel.country || intel.countryCode || "",
        provider: intel.provider || intel.org || "",
        asn: intel.asn || ""
      })

    updateActiveCampaign({
      fingerprint: clusterFingerprint,
      record: {
        ip,
        network,
        address,
        country: intel.country || intel.countryCode || "",
        provider: intel.provider || intel.org || "",
        asn: intel.asn || ""
      },
      confidence: campaignConfidence
    })

    if (
      canScoreCampaignIndicator(
        "Attack Cluster",
        clusterFingerprint,
        now()
      )
    ) {
      increaseAttackScore(4, ["Attack Cluster"])
    } else {
      refreshFaucetState(["Attack Cluster"])
    }

    shieldModeUntil =
      now() + 15000

    logThreat(
      ip,
      network,
      "attack-cluster",
      JSON.stringify(cluster)
    )

    safeNotify(
      "notifyThreat",
      {
        type: "attack-cluster",
        ip,
        network,
        detail: cluster
      }
    )

    return {
      blocked: true,
      code: "FAUCET_BUSY",
      cluster
    }
  }

  const threatScore = getThreatScore(ip)
  const logs = (ipRequests.get(ip) || []).filter(
    item => now() - item < IP_WINDOW
  )

  const isUnknownProvider =
    intel.lookupFailed ||
    !intel.org ||
    !intel.asn

  const isUnknownBurst =
    isUnknownProvider &&
    logs.length + 1 >= 2

  if (isUnknownProvider) {
    logThreat(
      ip,
      network,
      "unknown-provider",
      rawIP
    )
  }

  if (logs.length >= MAX_BURST) {
    logThreat(ip, network, "burst-spam", `burst=${logs.length}`)
    safeNotify("notifyAbuse", ip, "burst", logs.length)
    addThreatScore(ip, 2)

    return {
      blocked: true,
      code: "TOO_MANY_REQUESTS",
      statusCode: 429,
      isUnknownBurst,
      cluster
    }
  }

  logs.push(now())
  ipRequests.set(ip, logs)
  trimMap(ipRequests)

  const addressCount = trackIPAddresses(ip, address)
  const level = getIPLevel(addressCount)

  if (level === "warning") {
    await sleep(600)
  }

  if (threatScore >= 5) {
    await sleep(1500)
  }

  if (level === "abuse" || threatScore >= 8) {
    logThreat(ip, network, "multi-wallet", `wallets=${addressCount}`)
    safeNotify("notifyAbuse", ip, "multi-wallet", addressCount)

    return {
      blocked: true,
      code: "MULTI_WALLET",
      isUnknownBurst,
      cluster
    }
  }

  return {
    blocked: false,
    isUnknownProvider,
    isUnknownBurst,
    cluster
  }
}



/* =========================
SECURITY HELPER
========================= */
function normalizeIP(ip = "") {
  ip = String(ip || "").trim()

  if (!ip) {
    return ""
  }

  /* =========================
  IPV4-MAPPED IPV6
  ========================= */
  if (ip.startsWith("::ffff:")) {
    ip = ip.replace("::ffff:", "")
  }

  const ipType = net.isIP(ip)

  /* =========================
  INVALID OR IPV4
  ========================= */
  if (ipType === 0 || ipType === 4) {
    return ip
  }

  /* =========================
  IPV6 NORMALIZATION
  ========================= */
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

/* =========================
THREAT SCORE
========================= */
function addThreatScore(ip, score = 1) {
  const next = (threatScores.get(ip) || 0) + score
  threatScores.set(ip, next)
  trimMap(threatScores)
  return next
}

function getThreatScore(ip) {
  return threatScores.get(ip) || 0
}

/* =========================
ADDRESS LOCK
========================= */
function lockAddress(address) {
  const current = addressLocks.get(address)

  if (current && now() - current < ADDRESS_LOCK_TTL) {
    return false
  }

  addressLocks.set(address, now())
  trimMap(addressLocks)
  return true
}

function unlockAddress(address) {
  addressLocks.delete(address)
}



/* =========================
MULTI WALLET DETECTION
========================= */
function trackIPAddresses(ip, address) {
  const current = now()
  const existing = ipAddressMap.get(ip) || []
  const records = existing.filter(item => current - item.time < ADDRESS_WINDOW)

  if (!records.some(item => item.address === address)) {
    records.push({
      address,
      time: current
    })
  }

  ipAddressMap.set(ip, records)
  trimMap(ipAddressMap)
  return records.length
}

/* =========================
RATE LIMIT
========================= */
function getIPLevel(count) {
  if (count <= 5) {
    return "normal"
  }

  if (count <= 10) {
    return "warning"
  }

  return "abuse"
}

/* =========================
ASN
========================= */
function trackASN(asn, address) {
  if (!asn) {
    return 0
  }

  const day = todayUTC()

  stmtInsertASNLog.run(
    asn,
    address,
    day,
    now()
  )

  const row =
    stmtCountASNLog.get(
      asn,
      day
    )

  return Number(
    row?.total || 0
  )
}

/* =========================
ATTACK CLUSTER DETECTION
========================= */
function trackAttackCluster(
  provider,
  city,
  ip,
  address
) {
  const current = now()

  const key =
    `${provider}|${city}`

  const records =
    attackClusters.get(key) || []

  const active =
    records.filter(
      item =>
        current - item.time < 5000
    )

  active.push({
    ip,
    address,
    time: current
  })

  attackClusters.set(
    key,
    active
  )

  const ips =
    new Set(
      active.map(
        item => item.ip
      )
    )

  const wallets =
    new Set(
      active.map(
        item => item.address
      )
    )

  return {
    ips: ips.size,
    wallets: wallets.size,
    requests: active.length
  }
}

/* =========================
IP INTELLIGENCE LOOKUP
========================= */
async function getIPIntel(ip) {
  const startedAt = now()
  const lookupIP = normalizeLookupIP(ip)
  const cacheKey = normalizeIP(lookupIP) || lookupIP
  const failedProviders = []

  try {
    if (proxyIntel.isEnabled) {
      const cachedFindIPVerdict = getCachedFindIPVerdict(cacheKey)

      if (cachedFindIPVerdict) {
        logIPIntelLookup({
          provider: "findip",
          source: cachedFindIPVerdict.source,
          memoryCache: true,
          sqliteCache: false,
          lookupTime: now() - startedAt
        })

        return cachedFindIPVerdict
      }
    }

    const cached = ipIntelCache.get(cacheKey)

    if (
      cached &&
      now() - cached.time < IP_INTEL_CACHE_TTL &&
      (!proxyIntel.isEnabled || cached.data.findipVerified)
    ) {
      logIPIntelLookup({
        provider: cached.data.source,
        source: cached.data.source,
        memoryCache: true,
        sqliteCache: false,
        lookupTime: now() - startedAt
      })

      return cached.data
    }

    const sqliteCached = stmtGetIPCache.get(cacheKey)

    if (
      sqliteCached &&
      !proxyIntel.isEnabled &&
      now() - Number(sqliteCached.updated_at || 0) < IP_INTEL_SQLITE_TTL
    ) {
      const intel = intelFromSQLiteRow(sqliteCached)

      ipIntelCache.set(cacheKey, {
        data: intel,
        time: now()
      })
      trimMap(ipIntelCache)

      logIPIntelLookup({
        provider: intel.source,
        source: intel.source,
        memoryCache: false,
        sqliteCache: true,
        lookupTime: now() - startedAt
      })

      return intel
    }

    for (const provider of getIPIntelProviderOrder()) {
      if (
        typeof provider.isConfigured === "function" &&
        !provider.isConfigured()
      ) {
        failedProviders.push(`${provider.name}:not-configured`)
        continue
      }

      if (!isIPIntelProviderAvailable(provider.name)) {
        failedProviders.push(`${provider.name}:cooldown`)
        continue
      }

      try {
        const intel = await provider.lookup(lookupIP)

        if (!isValidIPIntel(intel)) {
          throw new Error(`${provider.name} invalid response`)
        }

        markIPIntelProviderSuccess(provider.name)

        const resolvedIntel =
          proxyIntel.isEnabled && !intel.findipVerified
            ? { ...intel, findipUnavailable: true }
            : intel

        ipIntelCache.set(cacheKey, {
          data: resolvedIntel,
          time: now()
        })
        trimMap(ipIntelCache)

        cacheFindIPVerdict(cacheKey, resolvedIntel)

        stmtUpsertIPCache.run(
          cacheKey,
          intel.org || "",
          intel.asn || "",
          intel.country || "",
          intel.countryCode || "",
          intel.city || "",
          intel.region || "",
          intel.provider || intel.org || "",
          intel.source || provider.name,
          now()
        )

        logIPIntelLookup({
          provider: provider.name,
          source: intel.source,
          memoryCache: false,
          sqliteCache: false,
          fallback: failedProviders.join(","),
          lookupTime: now() - startedAt
        })

        return resolvedIntel
      } catch (err) {
        failedProviders.push(provider.name)
        markIPIntelProviderFailure(provider.name, err)
      }
    }

    throw new Error(
      `All IP intel providers failed: ${failedProviders.join(",")}`
    )
  } catch (err) {
    console.error("[IP INTEL ERROR]", err.message)

    const failedIntel = {
      org: "",
      asn: "",
      country: "",
      countryCode: "",
      city: "",
      region: "",
      provider: "",
      datacenter: false,
      vpn: false,
      proxy: false,
      residentialProxy: false,
      proxyType: "",
      riskScore: 0,
      riskLevel: "",
      riskVerdict: "",
      findipVerified: false,
      findipUnavailable: proxyIntel.isEnabled,
      isDatacenter: false,
      datacenterProvider: "",
      datacenterProviderKey: "",
      source: "",
      lookupFailed: true
    }

    logIPIntelLookup({
      provider: "",
      source: "",
      memoryCache: false,
      sqliteCache: false,
      fallback: failedProviders.join(","),
      lookupTime: now() - startedAt
    })

    return failedIntel
  }
}

/* =========================
THREAT LOG
========================= */
function logThreat(ip, network, type, detail = "") {
  try {
    stmtInsertThreat.run(
      ip,
      network,
      type,
      String(detail).slice(0, 500),
      now(),
      getActiveCampaignId()
    )
  } catch (err) {
    console.error("[THREAT LOG ERROR]", err)
  }
}

/* =========================
DATACENTER ALERT COOLDOWN
========================= */
function canNotifyDatacenter(ip) {
  const last = datacenterAlertCooldown.get(ip)

  if (last && now() - last < DATACENTER_ALERT_TTL) {
    return false
  }

  datacenterAlertCooldown.set(ip, now())
  return true
}



/* =========================
RATE LIMIT CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, logs] of ipRequests) {
    const filtered = logs.filter(value => current - value < IP_WINDOW)

    if (filtered.length) {
      ipRequests.set(ip, filtered)
    } else {
      ipRequests.delete(ip)
    }
  }
}, 60 * 1000)

/* =========================
MULTI WALLET CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, records] of ipAddressMap) {
    const filtered = records.filter(item => current - item.time < ADDRESS_WINDOW)

    if (filtered.length) {
      ipAddressMap.set(ip, filtered)
    } else {
      ipAddressMap.delete(ip)
    }
  }
}, 10 * 60 * 1000)

/* =========================
TARGETED ATTACK DELAY CLEANUP
========================= */
setInterval(() => {
  const current = now()
  const caches = [
    attackDelayByIP,
    attackDelayByCampaign,
    attackDelayByASN,
    attackDelayByProvider,
    attackDelayByDatacenter,
    attackDelayByWallet
  ]

  for (const cache of caches) {
    for (const [key, until] of cache) {
      if (until <= current) {
        cache.delete(key)
      }
    }
  }

  if (faucetState !== FAUCET_STATE.ATTACK) {
    attackDelayApplied.clear()
  } else {
    const activePrefix =
      `${faucetStateChangedAt}:`

    for (const key of attackDelayApplied.keys()) {
      if (!String(key).startsWith(activePrefix)) {
        attackDelayApplied.delete(key)
      }
    }
  }
}, 5 * 60 * 1000)

/* =========================
THREAT DECAY
========================= */
setInterval(() => {
  for (const [ip, score] of threatScores) {
    const next = Math.max(score - 1, 0)

    if (next <= 0) {
      threatScores.delete(ip)
    } else {
      threatScores.set(ip, next)
    }
  }
}, THREAT_DECAY_MS)

/* =========================
ATTACK SCORE DECAY
========================= */
setInterval(() => {
  const current = now()

  if (attackScore > 0) {
    attackScore = Math.max(attackScore - 1, 0)
  }

  campaignConfidence =
    Math.max(campaignConfidence - CAMPAIGN_CONFIDENCE_DECAY_STEP, 0)

  pruneCampaignRequests(current)
  cleanupCampaignIndicatorEvents(current)

  if (
    activeCampaign &&
    current - activeCampaign.updatedAt > CAMPAIGN_ACTIVE_TTL_MS
  ) {
    persistActiveCampaign()
    activeCampaign = null
  } else {
    persistActiveCampaign()
  }

  refreshFaucetState(["Score decay"])
}, CAMPAIGN_DECAY_INTERVAL_MS)



/* =========================
DATACENTER CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, value] of datacenterAlertCooldown) {
    if (current - value > DATACENTER_ALERT_TTL) {
      datacenterAlertCooldown.delete(ip)
    }
  }
}, 30 * 60 * 1000)

/* =========================
IP INTELLIGENCE CACHE CLEANUP
========================= */
setInterval(() => {
  const current = now()

  for (const [ip, item] of ipIntelCache) {
    if (current - item.time > IP_INTEL_CACHE_TTL) {
      ipIntelCache.delete(ip)
    }
  }

  for (const [ip, item] of findIPVerdictCache) {
    if (current - item.time > findIPVerdictCacheMs) {
      findIPVerdictCache.delete(ip)
    }
  }

  for (const [key, timestamp] of findIPUnavailableAlerts) {
    if (current - timestamp > findIPUnavailableAlertCooldownMs) {
      findIPUnavailableAlerts.delete(key)
    }
  }
}, 60 * 60 * 1000)



  function isShieldModeActive() {
    return now() < shieldModeUntil
  }

  /* =========================
  REQUEST SECURITY PIPELINE
  ========================= */
  async function analyzeRequest({
    rawIP,
    ip,
    network,
    address
  }) {
    const intel = await getIPIntel(rawIP)

    const adaptiveCountryBlock =
      adaptiveNetwork.checkCountryBlock({
        network,
        country: intel.country,
        countryCode: intel.countryCode
      })

    if (adaptiveCountryBlock.blocked) {
      return {
        ...adaptiveCountryBlock,
        intel,
        datacenterProvider: "",
        datacenterLimitKey: ""
      }
    }

    const {
      datacenterProvider,
      datacenterLimitKey
    } = getDatacenterLimitInfo(network, intel)

    const datacenterPolicyActive =
      isDatacenterPolicyActive()

    const policyIntel =
      intel.isDatacenter && !datacenterPolicyActive
        ? { ...intel, isDatacenter: false }
        : intel

    const findIPProxyPolicy = checkFindIPProxyPolicy({ ip, network, intel })

    if (findIPProxyPolicy.blocked) {
      return {
        ...findIPProxyPolicy,
        intel,
        datacenterProvider,
        datacenterLimitKey
      }
    }

    notifyFindIPUnavailable({ ip, network, intel })

    if (intel.isDatacenter) {
      const datacenterFaucetFlow =
        datacenterService.analyze({
          ip,
          network,
          intel,
          datacenterProvider,
          datacenterLimitKey,
          stage: "faucet"
        })

      if (datacenterFaucetFlow.blocked) {
        return {
          blocked: true,
          code: datacenterFaucetFlow.code,
          statusCode: datacenterFaucetFlow.statusCode,
          intel,
          datacenterProvider,
          datacenterLimitKey
        }
      }
    }

    const targetedDelay =
      getTargetedAttackDelay({
        ip,
        network,
        intel: policyIntel,
        address
      }) ||
      applyTargetedAttackDelay({
        ip,
        network,
        intel: policyIntel,
        address
      })

    if (targetedDelay) {
      return {
        blocked: true,
        code: "COOLDOWN",
        statusCode: 200,
        extra: {
          ...targetedDelay,
          targetedDelay: true
        },
        intel,
        datacenterProvider,
        datacenterLimitKey
      }
    }

    trackCampaignRequest({
      ip,
      network,
      intel: policyIntel,
      address,
      cluster: null,
      isUnknownBurst: false
    })

    let isUnknownProvider = false
    let isUnknownBurst = false

    if (intel.isDatacenter) {
      const datacenterFlow =
        datacenterService.analyze({
          ip,
          network,
          intel,
          datacenterProvider,
          datacenterLimitKey
        })

      if (datacenterFlow.blocked) {
        return {
          blocked: true,
          code: datacenterFlow.code,
          statusCode: datacenterFlow.statusCode,
          intel,
          datacenterProvider,
          datacenterLimitKey
        }
      }
    }

    if (!intel.isDatacenter || !datacenterPolicyActive) {
      const residentialFlow =
        await processResidentialRequest({
          rawIP,
          ip,
          network,
          intel: policyIntel,
          address
        })

      const existingHistoricalSignal =
        scoreHistoricalReputationSignal({
          blocked: residentialFlow.blocked,
          code: residentialFlow.code,
          isUnknownProvider: residentialFlow.isUnknownProvider,
          isUnknownBurst: residentialFlow.isUnknownBurst,
          cluster: residentialFlow.cluster
        })

      const historicalSignal =
        existingHistoricalSignal

      const historicalIntel = {
        ...policyIntel,
        network
      }

      const historicalReputation =
        historicalSignal > 0
          ? increaseHistoricalReputation({
              intel: historicalIntel,
              points: historicalSignal
            })
          : recoverHistoricalReputation(historicalIntel)

      if (residentialFlow.blocked) {
        return {
          blocked: true,
          code: residentialFlow.code,
          statusCode: residentialFlow.statusCode,
          intel,
          datacenterProvider,
          datacenterLimitKey
        }
      }

      const historicalDecision =
        applyHistoricalReputationDecision(historicalReputation)

      if (historicalDecision.blocked) {
        return {
          ...historicalDecision,
          intel,
          datacenterProvider,
          datacenterLimitKey
        }
      }

      isUnknownProvider =
        residentialFlow.isUnknownProvider ||
        historicalDecision.isHistoricalWatch

      isUnknownBurst =
        residentialFlow.isUnknownBurst
    }

    return {
      blocked: false,
      intel,
      datacenterProvider,
      datacenterLimitKey,
      isUnknownProvider,
      isUnknownBurst
    }
  }

  /* =========================
  SESSION
  ========================= */
  async function recordInvalidSession(req) {
    const rawIP = req.ip
    const ip = normalizeIP(rawIP)
    const intel = await getIPIntel(rawIP)
    const provider =
      intel.datacenterProvider ||
      intel.findipVerified ||
      intel.org ||
      intel.asn ||
      ""
    const limitKey =
      intel.isDatacenter
        ? buildDatacenterLimitKey(req.network, intel, provider)
        : ""

    logThreat(
      ip,
      req.network,
      "invalid-session",
      "missing verify cookie"
    )

    safeNotify("notifyThreat", {
      type: "invalid-session",
      ip,
      network: req.network,
      detail: "missing verify cookie",
      provider,
      asn: intel.asn || "",
      country: intel.country || "",
      city: intel.city || "",
      limitKey
    })

    return {
      code: "VERIFY_AGAIN",
      statusCode: 403
    }
  }

  function recordInvalidUserAgent({
    ip,
    network,
    userAgent
  }) {
    logThreat(ip, network, "invalid-user-agent", userAgent)
    addThreatScore(ip, 2)

    safeNotify("notifyThreat", {
      type: "invalid-user-agent",
      ip,
      network,
      detail: userAgent
    })

    return {
      code: "VERIFY_AGAIN"
    }
  }

  /* =========================
  CAPTCHA
  ========================= */
  function recordCaptchaFailure({
    ip,
    network,
    detail,
    intel
  }) {
    addThreatScore(ip, 1)

    logThreat(
      ip,
      network,
      "captcha-failed",
      detail
    )

    try {
      reputation?.reportCaptchaFail({
        ip,
        network,
        country: intel?.country || "",
        provider:
          intel?.datacenterProvider ||
          intel?.provider ||
          intel?.org ||
          "",
        asn: intel?.asn || "",
        timestamp: now()
      })
    } catch (err) {
      console.error("[REPUTATION REPORT ERROR]", err)
    }

    if (intel?.isDatacenter) {
      const provider =
        intel.datacenterProvider ||
        intel.org ||
        intel.asn ||
        ""

      safeNotify("notifyThreat", {
        type: "datacenter-ip",
        ip,
        network,
        detail: provider,
        provider: intel.org || "",
        asn: intel.asn || "",
        country: intel.country || "",
        city: intel.city || "",
        limitKey:
          buildDatacenterLimitKey(network, intel, provider)
      })
    }

    safeNotify("notifyThreat", {
      type: "captcha-failed",
      ip,
      network,
      detail,
      intel,
      provider: intel?.provider || intel?.org || "",
      country: intel?.country || "",
      city: intel?.city || "",
      asn: intel?.asn || ""
    })

    return {
      code: "CAPTCHA_FAILED"
    }
  }

  async function verifyClaimCaptcha({
    fetchFn,
    secret,
    sitekey,
    token,
    remoteIp,
    ip,
    network,
    intel
  }) {
    const result = await verifyHCaptcha({
      fetchFn,
      secret,
      sitekey,
      token,
      remoteIp
    })

    if (result.success) {
      return {
        blocked: false,
        result
      }
    }

    const captchaFailure =
      recordCaptchaFailure({
        ip,
        network,
        detail: "hCaptcha verification failed",
        intel
      })

    return {
      blocked: true,
      code: captchaFailure.code,
      result
    }
  }

  /* =========================
  DAILY LIMIT
  ========================= */
  function getEffectiveIPLimit({
    ipDailyLimit,
    isUnknownProvider
  }) {
    let effectiveLimit = ipDailyLimit

    if (isUnknownProvider) {
      effectiveLimit = 1
    }

    return effectiveLimit
  }

  function checkIPDailyLimit({
    ip,
    network,
    intel,
    ipData,
    effectiveLimit
  }) {
    if (intel.isDatacenter && isDatacenterPolicyActive()) {
      return {
        blocked: false
      }
    }

    if (ipData.count < effectiveLimit) {
      return {
        blocked: false
      }
    }

    logThreat(
      ip,
      network,
      "daily-limit",
      `count=${ipData.count}`
    )

    safeNotify(
      "notifyAbuse",
      ip,
      "daily-limit",
      ipData.count
    )

    return {
      blocked: true,
      code: "DAILY_LIMIT"
    }
  }

  /* =========================
  COOLDOWN
  ========================= */
  function normalizeClaimWindow({
    claim,
    today
  }) {
    if (claim.day !== today) {
      claim.count = 0
      claim.day = today
    }

    return claim
  }

  function checkClaimCooldown({
    claim,
    cooldown
  }) {
    if (now() - claim.last >= cooldown) {
      return {
        blocked: false
      }
    }

    const remainingMs = cooldown - (now() - claim.last)
    const minutes = Math.ceil(remainingMs / 60000)

    return {
      blocked: true,
      code: "COOLDOWN",
      statusCode: 200,
      extra: {
        cooldown: minutes,
        cooldownMs: remainingMs,
        nextClaimAt: claim.last + cooldown
      }
    }
  }

  function checkWalletLimit({
    claim,
    maxClaims
  }) {
    if (claim.count < maxClaims) {
      return {
        blocked: false
      }
    }

    return {
      blocked: true,
      code: "WALLET_LIMIT"
    }
  }

  /* =========================
  RATE LIMIT
  ========================= */
  function acquireAddressLock(address) {
    if (lockAddress(address)) {
      return {
        blocked: false
      }
    }

    return {
      blocked: true,
      code: "ADDRESS_LOCK"
    }
  }

  /* =========================
  REWARD CLASSIFICATION
  ========================= */
  function isSuspiciousProvider({
    intel,
    isUnknownBurst,
    isUnknownProvider
  }) {
    return (
      (intel.isDatacenter && isDatacenterPolicyActive()) ||
      (intel.findipVerified && intel.proxy) ||
      isUnknownBurst ||
      isUnknownProvider
    )
  }

  function getRewardType({
    suspiciousProvider
  }) {
    return suspiciousProvider
      ? "suspicious-mini"
      : "normal"
  }

  function classifyReward({
    intel,
    isUnknownBurst,
    isUnknownProvider,
    baseClaimAmount
  }) {
    const suspiciousProvider =
      isSuspiciousProvider({
        intel,
        isUnknownBurst,
        isUnknownProvider
      })

    const rewardType =
      getRewardType({
        suspiciousProvider
      })

    const miniClaimAmount =
      baseClaimAmount / MINI_REWARD_DIVISOR

    const claimAmount =
      suspiciousProvider
        ? (
            miniClaimAmount > 0n
              ? miniClaimAmount
              : 1n
          )
        : baseClaimAmount

    return {
      suspiciousProvider,
      rewardType,
      claimAmount
    }
  }

  function calculateReward({
    intel,
    isUnknownBurst,
    isUnknownProvider,
    baseClaimAmount,
    formatAmount
  }) {
    const reward =
      classifyReward({
        intel,
        isUnknownBurst,
        isUnknownProvider,
        baseClaimAmount
      })

    return {
      ...reward,
      claimAmountText: formatAmount(reward.claimAmount)
    }
  }

  function checkClaimAccess({
    ip,
    network,
    intel,
    ipData,
    ipDailyLimit,
    isUnknownProvider,
    claim,
    today,
    cooldown,
    maxClaims,
    address
  }) {
    const normalizedClaim =
      normalizeClaimWindow({
        claim,
        today
      })

    const claimCooldown =
      checkClaimCooldown({
        claim: normalizedClaim,
        cooldown
      })

    if (claimCooldown.blocked) {
      return {
        ...claimCooldown,
        claim: normalizedClaim
      }
    }

    const effectiveLimit =
      getEffectiveIPLimit({
        ipDailyLimit,
        isUnknownProvider
      })

    const ipDailyLimitResult =
      checkIPDailyLimit({
        ip,
        network,
        intel,
        ipData,
        effectiveLimit
      })

    if (ipDailyLimitResult.blocked) {
      return {
        ...ipDailyLimitResult,
        claim: normalizedClaim
      }
    }

    const walletLimit =
      checkWalletLimit({
        claim: normalizedClaim,
        maxClaims
      })

    if (walletLimit.blocked) {
      return {
        ...walletLimit,
        claim: normalizedClaim
      }
    }

    const addressLock =
      acquireAddressLock(address)

    if (addressLock.blocked) {
      return {
        ...addressLock,
        claim: normalizedClaim
      }
    }

    return {
      blocked: false,
      claim: normalizedClaim
    }
  }

  function checkPostCaptchaAccess({
    intel,
    ip,
    address,
    network,
    ipData,
    ipDailyLimit,
    isUnknownProvider,
    claim,
    today,
    cooldown,
    maxClaims
  }) {
    trackASN(
      intel.asn || `IP:${ip}`,
      address
    )

    return checkClaimAccess({
      ip,
      network,
      intel,
      ipData,
      ipDailyLimit,
      isUnknownProvider,
      claim,
      today,
      cooldown,
      maxClaims,
      address
    })
  }

  function recordProviderLimitIfNeeded({
    intel,
    datacenterLimitKey,
    datacenterProvider,
    ip,
    network
  }) {
    return datacenterService.recordProviderLimitIfNeeded({
      intel,
      datacenterLimitKey,
      datacenterProvider,
      ip,
      network
    })
  }

  return {
    addressLocks,
    threatScores,
    getFaucetStateSnapshot,
    getActiveCampaignId,
    getDatacenterProviderKey,
    getDatacenterLimitInfo,
    isDatacenterPolicyActive,
    getDatacenterProviderCount,
    isDatacenterProviderLimited,
    handleDatacenterRequest,
    processResidentialRequest,
    normalizeIP,
    addThreatScore,
    getThreatScore,
    lockAddress,
    unlockAddress,
    trackASN,
    getIPIntel,
    logThreat,
    canNotifyDatacenter,
    isShieldModeActive,
    analyzeRequest,
    recordInvalidSession,
    recordInvalidUserAgent,
    recordCaptchaFailure,
    verifyClaimCaptcha,
    getEffectiveIPLimit,
    checkIPDailyLimit,
    normalizeClaimWindow,
    checkClaimCooldown,
    checkWalletLimit,
    acquireAddressLock,
    isSuspiciousProvider,
    getRewardType,
    classifyReward,
    calculateReward,
    checkClaimAccess,
    checkPostCaptchaAccess,
    recordProviderLimitIfNeeded,
    recordSuccessfulResidentialClaim,
    recordSuccessfulFindIPProxyClaim,
    checkAdaptiveNetworkCooldown: adaptiveNetwork.checkNetworkCooldown,
    checkAdaptiveCountryBlock: adaptiveNetwork.checkCountryBlock,
    recordSuccessfulNetworkClaim: adaptiveNetwork.recordSuccessfulNetworkClaim
  }
}

module.exports = {
  verifyHCaptcha,
  verifyTurnstile,
  validateWallet,
  validateRequest,
  validateUserAgent,
  validateSession,
  validateToken,
  validateOrigin,
  validateReferer,
  publicErrorCode,
  createSecurityService
}
