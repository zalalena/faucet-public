function positiveNumber(value, fallback, minimum = 1) {
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed >= minimum ? parsed : fallback
}

function createAdaptiveService({ config = {}, statements, now, notify = () => {} }) {
  const enabled = config.NETWORK_ADAPTIVE_COOLDOWN_ENABLED === true
  const windowMs = positiveNumber(config.NETWORK_ADAPTIVE_WINDOW_MS, 60 * 60 * 1000, 60 * 1000)
  const claimThreshold = Math.floor(positiveNumber(config.NETWORK_ADAPTIVE_CLAIM_THRESHOLD, 30))
  const denseClaimCount = Math.floor(positiveNumber(config.NETWORK_ADAPTIVE_DENSE_CLAIM_COUNT, 10, 2))
  const denseIntervalMs = positiveNumber(config.NETWORK_ADAPTIVE_DENSE_INTERVAL_MS, 10 * 60 * 1000, 250)
  const escalationResetMs = positiveNumber(config.NETWORK_ADAPTIVE_ESCALATION_RESET_MS, 6 * 60 * 60 * 1000, 60 * 1000)
  const countryBlockEnabled = config.NETWORK_ADAPTIVE_COUNTRY_BLOCK_ENABLED === true
  const countryBlockMs = positiveNumber(config.NETWORK_ADAPTIVE_COUNTRY_BLOCK_MS, 24 * 60 * 60 * 1000, 60 * 60 * 1000)
  const cooldownByLevel = [
    positiveNumber(config.NETWORK_ADAPTIVE_LEVEL_1_MS, 5 * 60 * 1000, 60 * 1000),
    positiveNumber(config.NETWORK_ADAPTIVE_LEVEL_2_MS, 15 * 60 * 1000, 60 * 1000),
    positiveNumber(config.NETWORK_ADAPTIVE_LEVEL_3_MS, 30 * 60 * 1000, 60 * 1000)
  ]

  const {
    stmtGetNetworkAdaptiveState,
    stmtUpsertNetworkAdaptiveState,
    stmtGetNetworkAdaptiveCountryBlock,
    stmtUpsertNetworkAdaptiveCountryBlock,
    stmtGetRecentSuccessfulNetworkClaims
  } = statements

  function normalizeCountry({ country, countryCode } = {}) {
    const value = String(countryCode || country || "").trim().toLowerCase()
    return value && value !== "unknown" ? value : ""
  }

  function getNetworkState(network) {
    return stmtGetNetworkAdaptiveState.get(network) || {
      network,
      level: 0,
      cooldown_until: 0,
      escalation_expires_at: 0,
      last_triggered_at: 0
    }
  }

  function checkNetworkCooldown(network) {
    if (!enabled) return { blocked: false }

    const current = now()
    const state = getNetworkState(network)
    const cooldownUntil = Number(state.cooldown_until || 0)
    if (cooldownUntil <= current) return { blocked: false }

    const remainingMs = cooldownUntil - current
    return {
      blocked: true,
      code: "COOLDOWN",
      statusCode: 200,
      extra: {
        cooldown: Math.ceil(remainingMs / 60000),
        cooldownMs: remainingMs,
        nextClaimAt: cooldownUntil,
        adaptiveNetworkCooldown: true,
        adaptiveLevel: Number(state.level || 0)
      }
    }
  }

  function checkCountryBlock({ network, country, countryCode } = {}) {
    if (!enabled || !countryBlockEnabled) return { blocked: false }

    const normalizedCountry = normalizeCountry({ country, countryCode })
    if (!normalizedCountry) return { blocked: false }

    const block = stmtGetNetworkAdaptiveCountryBlock.get(network, normalizedCountry)
    if (Number(block?.blocked_until || 0) <= now()) return { blocked: false }

    return {
      blocked: true,
      // Country enforcement remains opaque to clients.
      code: "FAUCET_BUSY",
      statusCode: 200
    }
  }

  function hasDenseRecentBurst(records) {
    if (records.length < denseClaimCount) return false

    const recent = records.slice(0, denseClaimCount)
    const newest = Number(recent[0]?.created_at || 0)
    const oldest = Number(recent[recent.length - 1]?.created_at || 0)
    return !!newest && !!oldest && newest - oldest <= denseIntervalMs
  }

  function getBurstCountries(records) {
    const countries = new Set()

    for (const record of records.slice(0, denseClaimCount)) {
      const country = normalizeCountry({
        country: record.country,
        countryCode: record.country_code
      })
      if (country) countries.add(country)
    }

    return [...countries]
  }

  function saveNetworkCooldown({ network, level, current }) {
    const cooldownMs = cooldownByLevel[level - 1]
    const cooldownUntil = current + cooldownMs
    const escalationExpiresAt = current + escalationResetMs

    stmtUpsertNetworkAdaptiveState.run(
      network,
      level,
      cooldownUntil,
      escalationExpiresAt,
      current,
      current
    )

    return { cooldownMs, cooldownUntil, escalationExpiresAt }
  }

  function recordSuccessfulNetworkClaim(network) {
    if (!enabled) return { triggered: false }

    const current = now()
    const state = getNetworkState(network)

    // The global cooldown stops country rotation during an active attack.
    if (Number(state.cooldown_until || 0) > current) {
      return { triggered: false, protected: true }
    }

    const records = stmtGetRecentSuccessfulNetworkClaims.all(
      network,
      current - windowMs,
      Math.max(claimThreshold, denseClaimCount)
    )

    if (records.length < claimThreshold || !hasDenseRecentBurst(records)) {
      return { triggered: false }
    }

    const countries = getBurstCountries(records)
    const priorLevel =
      Number(state.escalation_expires_at || 0) > current
        ? Number(state.level || 0)
        : 0
    const level = Math.min(priorLevel + 1, cooldownByLevel.length)
    const cooldown = saveNetworkCooldown({ network, level, current })

    // Once all network cooldown levels have been served, block only the
    // countries observed in this latest attacking burst.
    const countryBlocks = []
    if (countryBlockEnabled && priorLevel >= cooldownByLevel.length) {
      for (const country of countries) {
        const blockedUntil = current + countryBlockMs
        stmtUpsertNetworkAdaptiveCountryBlock.run(
          network, country, blockedUntil, current, current, current
        )
        countryBlocks.push({ country, blockedUntil })
      }
    }

    const payload = {
      network,
      level,
      ...cooldown,
      countries,
      countryBlocks,
      countryBlockMs: countryBlocks.length ? countryBlockMs : 0,
      countryBlocked: countryBlocks.length > 0,
      claimsInWindow: records.length,
      denseClaimCount,
      denseIntervalMs,
      windowMs
    }

    notify(payload)
    return { triggered: true, ...payload }
  }

  return {
    checkNetworkCooldown,
    checkCountryBlock,
    recordSuccessfulNetworkClaim
  }
}

module.exports = {
  createAdaptiveService
}
