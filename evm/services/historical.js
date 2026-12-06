/* =========================
   HISTORICAL REPUTATION
   HARDENED FORENSIC VERSION V3
   ========================= */

function createHistoricalService({
  config = {},
  statements = {},
  now,
  trimMap,
  normalizeText,
  normalizeCountryCode,
  normalizeProviderKey,
  notifyHistoricalReputation
}) {
  /* =========================================================
     CONFIG
     ========================================================= */

  const HISTORICAL_REPUTATION_ENABLED =
    config.HISTORICAL_REPUTATION_ENABLED === undefined
      ? String(process.env.HISTORICAL_REPUTATION_ENABLED ?? "1").trim() === "1"
      : config.HISTORICAL_REPUTATION_ENABLED === true ||
        Number(config.HISTORICAL_REPUTATION_ENABLED) === 1

  const HISTORICAL_REPUTATION_TTL =
    Number(
      config.HISTORICAL_REPUTATION_TTL ??
      config.HISTORICAL_REPUTATION_TTL_MS ??
      process.env.HISTORICAL_REPUTATION_TTL_MS
    )

  const HISTORICAL_REPUTATION_MEDIUM_SCORE =
    Number(
      config.HISTORICAL_REPUTATION_MEDIUM_SCORE ??
      process.env.HISTORICAL_REPUTATION_MEDIUM_SCORE
    )

  const HISTORICAL_REPUTATION_HIGH_SCORE =
    Number(
      config.HISTORICAL_REPUTATION_HIGH_SCORE ??
      process.env.HISTORICAL_REPUTATION_HIGH_SCORE
    )

  const HISTORICAL_REPUTATION_COOLDOWN =
    Number(
      config.HISTORICAL_REPUTATION_COOLDOWN ??
      config.HISTORICAL_REPUTATION_COOLDOWN_MS ??
      process.env.HISTORICAL_REPUTATION_COOLDOWN_MS
    )

  const HISTORICAL_DISTRIBUTED_WINDOW_MS =
    Number(
      config.HISTORICAL_DISTRIBUTED_WINDOW_MS ??
      process.env.HISTORICAL_DISTRIBUTED_WINDOW_MS ??
      60 * 60 * 1000
    )

  /* =========================================================
     PROVIDER DISTRIBUTED SIGNAL
     ========================================================= */

  const HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD ??
      10
    )

  const HISTORICAL_DISTRIBUTED_IP_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_IP_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_IP_THRESHOLD ??
      5
    )

  const HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD ??
      5
    )

  const HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD ??
      20
    )

  const HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD ??
      10
    )

  const HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD =
    Number(
      config.HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD ??
      process.env.HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD ??
      10
    )

  /* =========================================================
     COUNTRY SIGNAL
     ========================================================= */

  const HISTORICAL_COUNTRY_CLAIM_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_CLAIM_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_CLAIM_THRESHOLD ??
      30
    )

  const HISTORICAL_COUNTRY_IP_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_IP_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_IP_THRESHOLD ??
      15
    )

  const HISTORICAL_COUNTRY_WALLET_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_WALLET_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_WALLET_THRESHOLD ??
      15
    )

  const HISTORICAL_COUNTRY_PROVIDER_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_PROVIDER_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_PROVIDER_THRESHOLD ??
      4
    )

  const HISTORICAL_COUNTRY_ASN_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_ASN_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_ASN_THRESHOLD ??
      4
    )

  const HISTORICAL_COUNTRY_NETWORK_THRESHOLD =
    Number(
      config.HISTORICAL_COUNTRY_NETWORK_THRESHOLD ??
      process.env.HISTORICAL_COUNTRY_NETWORK_THRESHOLD ??
      2
    )

  /* =========================================================
     COUNTRY ENFORCEMENT
     
     IMPORTANT:
     Country enforcement is SCORE DRIVEN.
     No second evidence gate is required.
     ========================================================= */

  const HISTORICAL_COUNTRY_BLOCK_SCORE =
    Number(
      config.HISTORICAL_COUNTRY_BLOCK_SCORE ??
      process.env.HISTORICAL_COUNTRY_BLOCK_SCORE ??
      5
    )

  const HISTORICAL_COUNTRY_BLOCK_MS =
    Number(
      config.HISTORICAL_COUNTRY_BLOCK_MS ??
      process.env.HISTORICAL_COUNTRY_BLOCK_MS ??
      2 * 60 * 60 * 1000
    )

  const HISTORICAL_COUNTRY_MAX_ENFORCEMENT_SCORE =
    Number(
      config.HISTORICAL_COUNTRY_MAX_ENFORCEMENT_SCORE ??
      process.env.HISTORICAL_COUNTRY_MAX_ENFORCEMENT_SCORE ??
      HISTORICAL_REPUTATION_MEDIUM_SCORE
    )

  /* =========================================================
     STATEMENTS
     ========================================================= */

  const {
    stmtGetHistoricalReputation,
    stmtUpsertHistoricalReputation
  } = statements

  /* =========================================================
     MEMORY STATE
     ========================================================= */

  const providerDistributedActivity = new Map()
  const countryDistributedActivity = new Map()
  const cooldownNotificationUntil = new Map()

  const HISTORICAL_REPUTATION_STATE = Object.freeze({
    NORMAL: "NORMAL",
    MEDIUM: "MEDIUM",
    HIGH: "HIGH"
  })

  /* =========================================================
     CANONICAL NORMALIZATION
     ========================================================= */

  function normalizeNetwork(network) {
    return normalizeProviderKey(
      normalizeText(network) || "global"
    )
  }

  function normalizeCountry(country, countryCode) {
    return normalizeProviderKey(
      normalizeText(country) ||
      normalizeCountryCode(countryCode) ||
      "unknown"
    )
  }

  function normalizeProvider(provider, org, asn) {
    return normalizeProviderKey(
      normalizeText(provider) ||
      normalizeText(org) ||
      normalizeText(asn) ||
      "unknown"
    )
  }

  function normalizeCity(city) {
    return normalizeText(city) || ""
  }

  function normalizeASN(asn) {
    return normalizeText(asn) || ""
  }

  function normalizeIP(ip) {
    return normalizeText(ip) || "unknown"
  }

  function normalizeAddress(address) {
    return normalizeText(address) || "unknown"
  }

  /* =========================================================
     IDENTITY HELPERS
     ========================================================= */

  function getResidentialReputationProvider(intel = {}) {
    return (
      normalizeText(intel.provider) ||
      normalizeText(intel.org) ||
      normalizeText(intel.asn) ||
      "unknown"
    )
  }

  function getResidentialReputationCountry(intel = {}) {
    return (
      normalizeText(intel.country) ||
      normalizeCountryCode(intel.countryCode) ||
      "unknown"
    )
  }

  function getHistoricalReputationKey(intel = {}) {
    return {
      network: normalizeNetwork(intel.network),
      country: normalizeCountry(
        intel.country,
        intel.countryCode
      ),
      provider: normalizeProvider(
        intel.provider,
        intel.org,
        intel.asn
      )
    }
  }

  /* =========================================================
     REPUTATION STATE
     ========================================================= */

  function getHistoricalReputationState(score) {
    const value = Number(score || 0)

    if (value >= HISTORICAL_REPUTATION_HIGH_SCORE) {
      return HISTORICAL_REPUTATION_STATE.HIGH
    }

    if (value >= HISTORICAL_REPUTATION_MEDIUM_SCORE) {
      return HISTORICAL_REPUTATION_STATE.MEDIUM
    }

    return HISTORICAL_REPUTATION_STATE.NORMAL
  }

  /* =========================================================
     NOTIFICATION
     ========================================================= */

  function sendHistoricalReputationNotification(
    event,
    payload = {}
  ) {
    try {
      if (typeof notifyHistoricalReputation === "function") {
        notifyHistoricalReputation({
          event,
          ...payload
        })
      }
    } catch (err) {
      console.error(
        "[HISTORICAL NOTIFY ERROR]",
        err
      )
    }
  }

  function canNotifyCooldown(key, until) {
    const current = now()

    const previousUntil =
      Number(
        cooldownNotificationUntil.get(key) || 0
      )

    if (previousUntil > current) {
      return false
    }

    cooldownNotificationUntil.set(
      key,
      Number(until || current)
    )

    trimMap(cooldownNotificationUntil)

    return true
  }

  /* =========================================================
     PROVIDER REPUTATION
     ========================================================= */

  function getRawProviderHistoricalReputation(
    intel = {}
  ) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      const {
        network,
        country,
        provider
      } = getHistoricalReputationKey(intel)

      return {
        state: HISTORICAL_REPUTATION_STATE.NORMAL,
        score: 0,
        network,
        country,
        provider
      }
    }

    if (intel.isDatacenter) {
      return {
        state: HISTORICAL_REPUTATION_STATE.NORMAL,
        score: 0
      }
    }

    const current = now()

    const {
      network,
      country,
      provider
    } = getHistoricalReputationKey(intel)

    const row =
      stmtGetHistoricalReputation?.get(
        network,
        country,
        provider,
        current
      )

    if (!row) {
      return {
        state: HISTORICAL_REPUTATION_STATE.NORMAL,
        score: 0,
        network,
        country,
        provider
      }
    }

    return {
      ...row,
      score: Number(row.score || 0),
      state:
        row.state ||
        getHistoricalReputationState(row.score)
    }
  }

  /* =========================================================
     COUNTRY REPUTATION
     ========================================================= */

  function getCountryHistoricalReputation(
    network,
    country
  ) {
    const normalizedNetwork =
      normalizeNetwork(network)

    const normalizedCountry =
      normalizeProviderKey(
        normalizeText(country) || "unknown"
      )

    const current = now()

    const row =
      stmtGetHistoricalReputation?.get(
        normalizedNetwork,
        normalizedCountry,
        "global",
        current
      )

    if (!row) {
      return {
        state: HISTORICAL_REPUTATION_STATE.NORMAL,
        score: 0,
        network: normalizedNetwork,
        country: normalizedCountry,
        provider: "global"
      }
    }

    return {
      ...row,
      score: Number(row.score || 0),
      state:
        row.state ||
        getHistoricalReputationState(row.score)
    }
  }

  /* =========================================================
     COMBINED REPUTATION
     ========================================================= */

  function getHistoricalReputation(intel = {}) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      const reputation =
        getRawProviderHistoricalReputation(intel)

      return {
        ...reputation,
        _providerScore: 0,
        _providerState: HISTORICAL_REPUTATION_STATE.NORMAL,
        _providerUpdatedAt: 0,
        _countryScore: 0,
        _countryState: HISTORICAL_REPUTATION_STATE.NORMAL,
        _countryUpdatedAt: 0,
        _countryReputationActive: false,
        _reputationSource: "DISABLED"
      }
    }

    const providerRep =
      getRawProviderHistoricalReputation(intel)

    if (intel.isDatacenter) {
      return {
        ...providerRep,

        _providerScore:
          Number(providerRep.score || 0),

        _providerState:
          providerRep.state,

        _providerUpdatedAt:
          Number(providerRep.updated_at || 0),

        _countryScore: 0,

        _countryState:
          HISTORICAL_REPUTATION_STATE.NORMAL,

        _countryUpdatedAt: 0,

        _countryReputationActive: false,

        _reputationSource: "PROVIDER"
      }
    }

    const country =
      getResidentialReputationCountry(intel)

    const network =
      normalizeNetwork(intel.network)

    const countryRep =
      getCountryHistoricalReputation(
        network,
        country
      )

    const providerScore =
      Number(providerRep.score || 0)

    const countryScore =
      Number(countryRep.score || 0)

    const providerUpdatedAt =
      Number(providerRep.updated_at || 0)

    const countryUpdatedAt =
      Number(countryRep.updated_at || 0)

    let effectiveScore = providerScore

    if (countryScore > 0) {
      effectiveScore = Math.max(
        providerScore,
        Math.min(
          countryScore,
          HISTORICAL_COUNTRY_MAX_ENFORCEMENT_SCORE
        )
      )
    }

    const effectiveState =
      getHistoricalReputationState(
        effectiveScore
      )

    return {
      ...providerRep,

      score: effectiveScore,
      state: effectiveState,

      _providerScore: providerScore,
      _providerState: providerRep.state,
      _providerUpdatedAt: providerUpdatedAt,

      _countryScore: countryScore,
      _countryState: countryRep.state,
      _countryUpdatedAt: countryUpdatedAt,

      _countryReputationActive:
        countryScore > 0,

      _reputationSource:
        providerScore >= countryScore
          ? "PROVIDER"
          : "COUNTRY"
    }
  }

  /* =========================================================
     SAVE
     ========================================================= */

  function saveHistoricalReputation({
    intel,
    score,
    current = now()
  }) {
    if (
      !HISTORICAL_REPUTATION_ENABLED ||
      intel.isDatacenter ||
      !stmtUpsertHistoricalReputation
    ) {
      return null
    }

    const {
      network,
      country,
      provider
    } = getHistoricalReputationKey(intel)

    const normalizedScore =
      Math.max(
        0,
        Number(score || 0)
      )

    const state =
      getHistoricalReputationState(
        normalizedScore
      )

    stmtUpsertHistoricalReputation.run(
      network,
      country,
      provider,
      normalizedScore,
      state,
      current,
      current,
      current + HISTORICAL_REPUTATION_TTL
    )

    return {
      network,
      country,
      provider,
      score: normalizedScore,
      state,
      expire_at:
        current +
        HISTORICAL_REPUTATION_TTL
    }
  }

  /* =========================================================
     ACCUMULATION
     ========================================================= */

  function increaseHistoricalReputation({
    intel,
    points
  }) {
    if (
      !HISTORICAL_REPUTATION_ENABLED ||
      points <= 0 ||
      intel.isDatacenter
    ) {
      return getHistoricalReputation(intel)
    }

    const current = now()

    const previous =
      getRawProviderHistoricalReputation(
        intel
      )

    const score =
      Number(previous.score || 0) +
      Number(points || 0)

    saveHistoricalReputation({
      intel,
      score,
      current
    })

    return getHistoricalReputation(intel)
  }

  /* =========================================================
     RECOVERY
     ========================================================= */

  function recoverHistoricalReputation(
    intel = {}
  ) {
    /*
     * No automatic healing.
     * Historical reputation remains authoritative
     * until its persisted TTL expires.
     */
    return getHistoricalReputation(intel)
  }

  /* =========================================================
     DISTRIBUTED ACTIVITY KEY
     ========================================================= */

  function getDistributedActivityKey({
    network,
    intel
  }) {
    const reputationKey =
      getHistoricalReputationKey({
        ...intel,
        network
      })

    return [
      reputationKey.network,
      reputationKey.country,
      reputationKey.provider
    ].join(":")
  }

  /* =========================================================
     DISTRIBUTED SIGNAL
     ========================================================= */

  function getDistributedActivitySignal(
    records = [],
    level = "PROVIDER"
  ) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      return {
        signal: 0,
        claims: 0,
        uniqueIPs: 0,
        uniqueWallets: 0,
        uniqueCities: 0,
        uniqueNetworks: 0,
        uniqueProviders: 0,
        uniqueASNs: 0,
        velocity: 0
      }
    }

    const claims = records.length

    if (claims < 2) {
      return {
        signal: 0,
        claims,
        uniqueIPs: claims,
        uniqueWallets: claims,
        uniqueCities: 0,
        uniqueNetworks: 0,
        uniqueProviders: 0,
        uniqueASNs: 0,
        velocity: 0
      }
    }

    const uniqueIPs =
      new Set(
        records.map(item => item.ip)
      ).size

    const uniqueWallets =
      new Set(
        records.map(item => item.address)
      ).size

    const uniqueCities =
      new Set(
        records
          .map(item => item.city)
          .filter(Boolean)
      ).size

    const uniqueNetworks =
      new Set(
        records.map(item => item.network)
      ).size

    const uniqueProviders =
      new Set(
        records
          .map(item => item.provider)
          .filter(Boolean)
      ).size

    const uniqueASNs =
      new Set(
        records
          .map(item => item.asn)
          .filter(Boolean)
      ).size

    const firstClaimTime =
      records[0]?.time || now()

    const lastClaimTime =
      records[records.length - 1]?.time ||
      firstClaimTime

    const timeSpanMinutes =
      Math.max(
        (lastClaimTime - firstClaimTime) /
          60000,
        1
      )

    const velocity =
      claims / timeSpanMinutes

    /* =======================================================
       COUNTRY SIGNAL
       ======================================================= */

    if (level === "COUNTRY") {
      const baseIdentityPressure =
        claims >=
          HISTORICAL_COUNTRY_CLAIM_THRESHOLD &&
        uniqueIPs >=
          HISTORICAL_COUNTRY_IP_THRESHOLD &&
        uniqueWallets >=
          HISTORICAL_COUNTRY_WALLET_THRESHOLD

      if (!baseIdentityPressure) {
        return {
          signal: 0,
          claims,
          uniqueIPs,
          uniqueWallets,
          uniqueCities,
          uniqueNetworks,
          uniqueProviders,
          uniqueASNs,
          velocity
        }
      }

      const providerOrASNPressure =
        uniqueProviders >=
          HISTORICAL_COUNTRY_PROVIDER_THRESHOLD ||
        uniqueASNs >=
          HISTORICAL_COUNTRY_ASN_THRESHOLD

      if (!providerOrASNPressure) {
        return {
          signal: 0,
          claims,
          uniqueIPs,
          uniqueWallets,
          uniqueCities,
          uniqueNetworks,
          uniqueProviders,
          uniqueASNs,
          velocity
        }
      }

      /*
       * Strong country signal.
       *
       * 2+ independent networks -> signal 5
       * Otherwise                -> signal 4
       */
      if (
        uniqueNetworks >=
        HISTORICAL_COUNTRY_NETWORK_THRESHOLD
      ) {
        return {
          signal: 5,
          claims,
          uniqueIPs,
          uniqueWallets,
          uniqueCities,
          uniqueNetworks,
          uniqueProviders,
          uniqueASNs,
          velocity
        }
      }

      return {
        signal: 4,
        claims,
        uniqueIPs,
        uniqueWallets,
        uniqueCities,
        uniqueNetworks,
        uniqueProviders,
        uniqueASNs,
        velocity
      }
    }

    /* =======================================================
       PROVIDER SIGNAL
       ======================================================= */

    if (
      claims >=
      HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD
    ) {
      if (
        uniqueIPs >=
          HISTORICAL_DISTRIBUTED_IP_THRESHOLD ||
        uniqueWallets >=
          HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD
      ) {
        if (
          uniqueNetworks >= 2 ||
          velocity > 5 ||
          uniqueCities >= 4
        ) {
          return {
            signal: 5,
            claims,
            uniqueIPs,
            uniqueWallets,
            uniqueCities,
            uniqueNetworks,
            uniqueProviders,
            uniqueASNs,
            velocity
          }
        }

        if (
          claims >=
            HISTORICAL_DISTRIBUTED_MEDIUM_CLAIM_THRESHOLD &&
          uniqueIPs >=
            HISTORICAL_DISTRIBUTED_MEDIUM_IP_THRESHOLD &&
          uniqueWallets >=
            HISTORICAL_DISTRIBUTED_MEDIUM_WALLET_THRESHOLD
        ) {
          return {
            signal: 4,
            claims,
            uniqueIPs,
            uniqueWallets,
            uniqueCities,
            uniqueNetworks,
            uniqueProviders,
            uniqueASNs,
            velocity
          }
        }

        return {
          signal: 2,
          claims,
          uniqueIPs,
          uniqueWallets,
          uniqueCities,
          uniqueNetworks,
          uniqueProviders,
          uniqueASNs,
          velocity
        }
      }
    }

    if (
      uniqueWallets >=
        HISTORICAL_DISTRIBUTED_WALLET_THRESHOLD &&
      uniqueIPs < 3
    ) {
      return {
        signal: 2,
        claims,
        uniqueIPs,
        uniqueWallets,
        uniqueCities,
        uniqueNetworks,
        uniqueProviders,
        uniqueASNs,
        velocity
      }
    }

    if (
      claims >=
        HISTORICAL_DISTRIBUTED_CLAIM_THRESHOLD * 2 &&
      uniqueWallets <= 2
    ) {
      return {
        signal: 3,
        claims,
        uniqueIPs,
        uniqueWallets,
        uniqueCities,
        uniqueNetworks,
        uniqueProviders,
        uniqueASNs,
        velocity
      }
    }

    return {
      signal: 0,
      claims,
      uniqueIPs,
      uniqueWallets,
      uniqueCities,
      uniqueNetworks,
      uniqueProviders,
      uniqueASNs,
      velocity
    }
  }

  /* =========================================================
     TRACK DISTRIBUTED ACTIVITY
     ========================================================= */

  function trackDistributedActivity({
    network,
    intel,
    ip,
    address,
    current = now()
  }) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      return {
        signal: 0,
        points: 0,
        providerPoints: 0,
        countryPoints: 0
      }
    }

    if (intel.isDatacenter) {
      return {
        signal: 0,
        points: 0,
        providerPoints: 0,
        countryPoints: 0
      }
    }

    /* -------------------------------------------------------
       Canonical values.
       IMPORTANT:
       These are used both for Map keys and records.
       ------------------------------------------------------- */

    const normalizedNetwork =
      normalizeNetwork(network)

    const normalizedCountry =
      normalizeCountry(
        intel.country,
        intel.countryCode
      )

    const normalizedProvider =
      normalizeProvider(
        intel.provider,
        intel.org,
        intel.asn
      )

    const normalizedIP =
      normalizeIP(ip)

    const normalizedAddress =
      normalizeAddress(address)

    const normalizedCity =
      normalizeCity(intel.city)

    const normalizedASN =
      normalizeASN(intel.asn)

    const normalizedOrg =
      normalizeText(intel.org) || ""

    /* -------------------------------------------------------
       Canonical Map keys
       ------------------------------------------------------- */

    const provKey =
      `${normalizedNetwork}:` +
      `${normalizedCountry}:` +
      `${normalizedProvider}`

    const ctryKey =
      `${normalizedNetwork}:` +
      `${normalizedCountry}`

    /* -------------------------------------------------------
       Load buckets
       ------------------------------------------------------- */

    const provBucket =
      providerDistributedActivity.get(
        provKey
      ) || {
        records: [],
        lastSignal: 0
      }

    const ctryBucket =
      countryDistributedActivity.get(
        ctryKey
      ) || {
        records: [],
        lastSignal: 0
      }

    /* -------------------------------------------------------
       Sliding window
       ------------------------------------------------------- */

    const provRecords =
      (provBucket.records || [])
        .filter(
          item =>
            current - item.time <
            HISTORICAL_DISTRIBUTED_WINDOW_MS
        )

    const ctryRecords =
      (ctryBucket.records || [])
        .filter(
          item =>
            current - item.time <
            HISTORICAL_DISTRIBUTED_WINDOW_MS
        )

    /*
     * IMPORTANT FIX:
     *
     * Recalculate previous signal from the active window.
     * Do not trust a stale lastSignal if records have expired.
     */

    const previousProvEval =
      getDistributedActivitySignal(
        provRecords,
        "PROVIDER"
      )

    const previousCtryEval =
      getDistributedActivitySignal(
        ctryRecords,
        "COUNTRY"
      )

    const prevProvSignal =
      previousProvEval.signal

    const prevCtrySignal =
      previousCtryEval.signal

    /* -------------------------------------------------------
       New canonical activity record
       ------------------------------------------------------- */

    const newRecord = {
      time: current,

      ip: normalizedIP,

      address: normalizedAddress,

      city: normalizedCity,

      network: normalizedNetwork,

      provider: normalizedProvider,

      asn: normalizedASN,

      org: normalizedOrg
    }

    provRecords.push(newRecord)
    ctryRecords.push(newRecord)

    /* -------------------------------------------------------
       Evaluate current window
       ------------------------------------------------------- */

    const provEval =
      getDistributedActivitySignal(
        provRecords,
        "PROVIDER"
      )

    const ctryEval =
      getDistributedActivitySignal(
        ctryRecords,
        "COUNTRY"
      )

    const nextProvSignal =
      provEval.signal

    const nextCtrySignal =
      ctryEval.signal

    /* =======================================================
       SCORE ACCUMULATION
       ======================================================= */

    let provPoints = 0
    let ctryPoints = 0

    /*
     * Escalation:
     *
     * 0 -> 2 = +2
     * 2 -> 4 = +4
     * 4 -> 5 = +5
     *
     * Plateau:
     *
     * 5 -> 5 = +1
     *
     * This keeps continuous pressure alive.
     */

    if (nextProvSignal > prevProvSignal) {
      provPoints = nextProvSignal
    } else if (nextProvSignal > 0) {
      provPoints = 1
    }

    if (nextCtrySignal > prevCtrySignal) {
      ctryPoints = nextCtrySignal
    } else if (nextCtrySignal > 0) {
      ctryPoints = 1
    }

    /* -------------------------------------------------------
       Persist memory state
       ------------------------------------------------------- */

    providerDistributedActivity.set(
      provKey,
      {
        records: provRecords,
        lastSignal: nextProvSignal
      }
    )

    countryDistributedActivity.set(
      ctryKey,
      {
        records: ctryRecords,
        lastSignal: nextCtrySignal
      }
    )

    trimMap(providerDistributedActivity)
    trimMap(countryDistributedActivity)

    /* =======================================================
       PROVIDER ESCALATION NOTIFICATION
       ======================================================= */

    if (provPoints > 0) {
      if (
        nextProvSignal >
        prevProvSignal
      ) {
        sendHistoricalReputationNotification(
          "PROVIDER_ESCALATION",
          {
            network: normalizedNetwork,
            country: normalizedCountry,
            provider: normalizedProvider,

            signal: nextProvSignal,
            points: provPoints,

            claims: provEval.claims,
            uniqueIPs: provEval.uniqueIPs,
            uniqueWallets:
              provEval.uniqueWallets,

            uniqueCities:
              provEval.uniqueCities,

            uniqueNetworks:
              provEval.uniqueNetworks,

            uniqueProviders:
              provEval.uniqueProviders,

            uniqueASNs:
              provEval.uniqueASNs,

            velocity:
              provEval.velocity
          }
        )
      }
    }

    /* =======================================================
       COUNTRY ESCALATION NOTIFICATION
       ======================================================= */

    if (ctryPoints > 0) {
      if (
        nextCtrySignal >
        prevCtrySignal
      ) {
        sendHistoricalReputationNotification(
          "COUNTRY_ESCALATION",
          {
            country: normalizedCountry,
            network: normalizedNetwork,

            signal: nextCtrySignal,
            points: ctryPoints,

            claims: ctryEval.claims,
            uniqueIPs: ctryEval.uniqueIPs,
            uniqueWallets:
              ctryEval.uniqueWallets,

            uniqueProviders:
              ctryEval.uniqueProviders,

            uniqueASNs:
              ctryEval.uniqueASNs,

            uniqueNetworks:
              ctryEval.uniqueNetworks,

            uniqueCities:
              ctryEval.uniqueCities,

            velocity:
              ctryEval.velocity
          }
        )
      }
    }

    return {
      signal:
        Math.max(
          nextProvSignal,
          nextCtrySignal
        ),

      points:
        Math.max(
          provPoints,
          ctryPoints
        ),

      providerPoints: provPoints,

      countryPoints: ctryPoints,

      claims: provEval.claims,

      uniqueIPs:
        provEval.uniqueIPs,

      uniqueWallets:
        provEval.uniqueWallets,

      countryClaims:
        ctryEval.claims,

      countryUniqueIPs:
        ctryEval.uniqueIPs,

      countryUniqueWallets:
        ctryEval.uniqueWallets,

      countryUniqueProviders:
        ctryEval.uniqueProviders,

      countryUniqueASNs:
        ctryEval.uniqueASNs,

      countryUniqueNetworks:
        ctryEval.uniqueNetworks,

      countryUniqueCities:
        ctryEval.uniqueCities,

      countryVelocity:
        ctryEval.velocity
    }
  }

  /* =========================================================
     GENERAL HISTORICAL SIGNAL
     ========================================================= */

  function scoreHistoricalReputationSignal({
    blocked,
    code,
    isUnknownProvider,
    isUnknownBurst,
    cluster
  }) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      return 0
    }

    if (
      cluster?.wallets >= 5 &&
      cluster?.ips >= 5
    ) {
      return 5
    }

    if (code === "MULTI_WALLET") {
      return 4
    }

    if (code === "TOO_MANY_REQUESTS") {
      return 3
    }

    if (isUnknownBurst) {
      return 2
    }

    if (
      blocked ||
      isUnknownProvider
    ) {
      return 1
    }

    return 0
  }

  /* =========================================================
     DECISION / ENFORCEMENT
     ========================================================= */

  function applyHistoricalReputationDecision(
    reputation
  ) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      return {
        blocked: false,
        isHistoricalWatch: false,
        reputationSource: "DISABLED",
        providerScore: 0,
        countryScore: 0
      }
    }

    const providerScore =
      Number(
        reputation._providerScore || 0
      )

    const countryScore =
      Number(
        reputation._countryScore || 0
      )

    const current = now()

    /* =======================================================
       PROVIDER HARD COOLDOWN
       ======================================================= */

    if (
      providerScore >=
      HISTORICAL_REPUTATION_HIGH_SCORE
    ) {
      const updatedAt =
        Number(
          reputation._providerUpdatedAt ||
          current
        )

      const blockExpireAt =
        updatedAt +
        HISTORICAL_REPUTATION_COOLDOWN

      const remainingMs =
        blockExpireAt - current

      if (remainingMs > 0) {
        const cooldownKey =
          `PROVIDER:` +
          `${reputation.network}:` +
          `${reputation.country}:` +
          `${reputation.provider}`

        if (
          canNotifyCooldown(
            cooldownKey,
            blockExpireAt
          )
        ) {
          sendHistoricalReputationNotification(
            "PROVIDER_COOLDOWN",
            {
              network:
                reputation.network,

              country:
                reputation.country,

              provider:
                reputation.provider,

              providerScore,

              cooldownMs:
                remainingMs,

              nextClaimAt:
                blockExpireAt,

              reputationSource:
                "PROVIDER"
            }
          )
        }

        return {
          blocked: true,

          code: "COOLDOWN",

          statusCode: 200,

          extra: {
            cooldown:
              Math.ceil(
                remainingMs / 60000
              ),

            cooldownMs:
              remainingMs,

            nextClaimAt:
              blockExpireAt,

            reputationSource:
              "PROVIDER"
          }
        }
      }
    }

    /* =======================================================
       COUNTRY SCORE-DRIVEN COOLDOWN
       
       IMPORTANT:
       No evidence gate here.
       
       Country block condition:
       
         country reputation active
         &&
         countryScore >= BLOCK_SCORE
       
       ======================================================= */

    if (
      reputation._countryReputationActive ===
        true &&
      countryScore >=
        HISTORICAL_COUNTRY_BLOCK_SCORE
    ) {
      const countryUpdatedAt =
        Number(
          reputation._countryUpdatedAt ||
          current
        )

      const countryBlockExpireAt =
        countryUpdatedAt +
        HISTORICAL_COUNTRY_BLOCK_MS

      const remainingMs =
        countryBlockExpireAt - current

      if (remainingMs > 0) {
        const cooldownKey =
          `COUNTRY:` +
          `${reputation.network}:` +
          `${reputation.country}`

        if (
          canNotifyCooldown(
            cooldownKey,
            countryBlockExpireAt
          )
        ) {
          sendHistoricalReputationNotification(
            "COUNTRY_COOLDOWN",
            {
              network:
                reputation.network,

              country:
                reputation.country ||
                "unknown",

              countryScore,

              cooldownMs:
                remainingMs,

              nextClaimAt:
                countryBlockExpireAt,

              reputationSource:
                "COUNTRY"
            }
          )
        }

        return {
          blocked: true,

          code:
            "COUNTRY_COOLDOWN",

          statusCode: 200,

          extra: {
            cooldown:
              Math.ceil(
                remainingMs / 60000
              ),

            cooldownMs:
              remainingMs,

            nextClaimAt:
              countryBlockExpireAt,

            reputationSource:
              "COUNTRY"
          }
        }
      }
    }

    /* =======================================================
       WATCH STATE
       ======================================================= */

    const isHistoricalWatch =
      providerScore >=
        HISTORICAL_REPUTATION_MEDIUM_SCORE ||
      countryScore >=
        HISTORICAL_REPUTATION_MEDIUM_SCORE

    return {
      blocked: false,

      isHistoricalWatch,

      reputationSource:
        providerScore >= countryScore
          ? "PROVIDER"
          : "COUNTRY",

      providerScore,

      countryScore
    }
  }

  /* =========================================================
     SUCCESSFUL RESIDENTIAL CLAIM
     ========================================================= */

  function recordSuccessfulResidentialClaim({
    network,
    intel,
    ip,
    address
  }) {
    if (!HISTORICAL_REPUTATION_ENABLED) {
      return {
        signal: 0,
        points: 0,
        providerPoints: 0,
        countryPoints: 0
      }
    }

    if (intel.isDatacenter) {
      return {
        signal: 0,
        points: 0,
        providerPoints: 0,
        countryPoints: 0
      }
    }

    const distributedSignal =
      trackDistributedActivity({
        network,
        intel,
        ip,
        address
      })

    /* -------------------------------------------------------
       COUNTRY reputation
       
       Stored as:
         network + country + global
       ------------------------------------------------------- */

    if (
      distributedSignal.countryPoints > 0
    ) {
      increaseHistoricalReputation({
        intel: {
          ...intel,
          network,
          provider: "global"
        },

        points:
          distributedSignal.countryPoints
      })
    }

    /* -------------------------------------------------------
       PROVIDER reputation
       
       Stored as:
         network + country + provider
       ------------------------------------------------------- */

    if (
      distributedSignal.providerPoints > 0
    ) {
      increaseHistoricalReputation({
        intel: {
          ...intel,
          network
        },

        points:
          distributedSignal.providerPoints
      })
    }

    return distributedSignal
  }

  /* =========================================================
     PERIODIC MEMORY CLEANUP
     ========================================================= */

  const cleanupInterval =
    setInterval(() => {
      const current = now()

      for (
        const [
          key,
          bucket
        ] of providerDistributedActivity
      ) {
        const filtered =
          (bucket.records || [])
            .filter(
              item =>
                current - item.time <
                HISTORICAL_DISTRIBUTED_WINDOW_MS
            )

        if (filtered.length) {
          /*
           * Recalculate signal after expiry.
           * Prevent stale lastSignal state.
           */
          const signal =
            getDistributedActivitySignal(
              filtered,
              "PROVIDER"
            ).signal

          providerDistributedActivity.set(
            key,
            {
              records: filtered,
              lastSignal: signal
            }
          )
        } else {
          providerDistributedActivity.delete(
            key
          )
        }
      }

      for (
        const [
          key,
          bucket
        ] of countryDistributedActivity
      ) {
        const filtered =
          (bucket.records || [])
            .filter(
              item =>
                current - item.time <
                HISTORICAL_DISTRIBUTED_WINDOW_MS
            )

        if (filtered.length) {
          /*
           * Recalculate signal after expiry.
           */
          const signal =
            getDistributedActivitySignal(
              filtered,
              "COUNTRY"
            ).signal

          countryDistributedActivity.set(
            key,
            {
              records: filtered,
              lastSignal: signal
            }
          )
        } else {
          countryDistributedActivity.delete(
            key
          )
        }
      }

      trimMap(providerDistributedActivity)
      trimMap(countryDistributedActivity)
      trimMap(cooldownNotificationUntil)
    }, 10 * 60 * 1000)

  /*
   * Do not keep the Node.js process alive only because
   * of this maintenance timer.
   */
  cleanupInterval.unref?.()

  /* =========================================================
     PUBLIC API
     ========================================================= */

  return {
    getResidentialReputationProvider,
    getResidentialReputationCountry,

    getHistoricalReputationKey,
    getHistoricalReputationState,

    getHistoricalReputation,

    saveHistoricalReputation,
    increaseHistoricalReputation,
    recoverHistoricalReputation,

    getDistributedActivityKey,
    getDistributedActivitySignal,
    trackDistributedActivity,

    scoreHistoricalReputationSignal,

    applyHistoricalReputationDecision,

    recordSuccessfulResidentialClaim
  }
}

module.exports = {
  createHistoricalService
}
