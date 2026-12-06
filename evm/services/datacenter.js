function isEnvSwitchEnabled(name, defaultValue = true) {
  const value = process.env[name]

  if (value === undefined || value === "") {
    return defaultValue
  }

  return String(value).trim() !== "0"
}

function parseDatacenterPolicyMode(value) {
  const normalized = String(value ?? "1").trim()

  return ["0", "1", "2"].includes(normalized)
    ? Number(normalized)
    : 1
}

function createDatacenterService({
  config,
  statements,
  now,
  normalizeProviderKey,
  normalizeCountryCode,
  logThreat,
  safeNotify
}) {
  const {
    DATACENTER_PROVIDER_WINDOW,
    DATACENTER_PROVIDER_LIMIT
  } = config

  const {
    stmtCountDatacenterProviderLog
  } = statements

  const DATACENTER_COUNTRY_LIMIT_ENABLED =
    isEnvSwitchEnabled("DATACENTER_COUNTRY_LIMIT_ENABLED", true)

  const DATACENTER_NETWORK_LIMIT_ENABLED =
    isEnvSwitchEnabled("DATACENTER_NETWORK_LIMIT_ENABLED", false)

  const DATACENTER_POLICY_MODE =
    parseDatacenterPolicyMode(process.env.DATACENTER_POLICY_MODE)

  function getDatacenterPolicyMode() {
    return DATACENTER_POLICY_MODE
  }

  function isDatacenterPolicyActive() {
    return DATACENTER_POLICY_MODE === 1
  }

  function isDatacenterBlocked() {
    return DATACENTER_POLICY_MODE === 2
  }

  function getDatacenterProviderKey(value = "") {
    const key = normalizeProviderKey(value)
    const aliases = {
      "amazon-web-services": "aws",
      amazon: "aws",
      aws: "aws",
      "google-cloud": "google",
      gcp: "google",
      google: "google",
      microsoft: "azure",
      azure: "azure",
      "oracle-cloud": "oracle",
      oracle: "oracle",
      oci: "oracle",
      ovhcloud: "ovh",
      ovh: "ovh",
      "1-1": "ionos",
      ionos: "ionos",
      "pq-hosting": "pq-host",
      "pq-host": "pq-host",
      pegtech: "peg-tech",
      "peg-tech": "peg-tech",
      "alpha-vps": "alphavps",
      alphavps: "alphavps",
      it7: "it7"
    }

    return aliases[key] || key
  }

  function getDatacenterCountryKey(intel = {}) {
    return (
      normalizeCountryCode(intel.countryCode || intel.country) ||
      normalizeProviderKey(intel.country) ||
      "unknown"
    )
  }

  function buildDatacenterLimitKey(network, intel = {}, datacenterProvider = "") {
    const provider =
      intel.datacenterProviderKey ||
      getDatacenterProviderKey(datacenterProvider)
    const scopeNetwork =
      DATACENTER_NETWORK_LIMIT_ENABLED ? network : "global"

    if (!DATACENTER_COUNTRY_LIMIT_ENABLED) {
      return `DC:${scopeNetwork}:${provider}`
    }

    const country =
      getDatacenterCountryKey(intel)

    return `DC:${scopeNetwork}:${country}:${provider}`
  }

  function getDatacenterLimitInfo(network, intel) {
    const datacenterProvider =
      intel.datacenterProvider ||
      intel.org ||
      intel.asn ||
      "unknown"

    const datacenterLimitKey =
      buildDatacenterLimitKey(
        network,
        intel,
        datacenterProvider
      )

    return {
      datacenterProvider,
      datacenterLimitKey
    }
  }

  function getDatacenterProviderCount(datacenterLimitKey, network) {
    const networkScope =
      DATACENTER_NETWORK_LIMIT_ENABLED ? network : ""
    const row =
      stmtCountDatacenterProviderLog.get(
        datacenterLimitKey,
        networkScope,
        networkScope,
        now() - DATACENTER_PROVIDER_WINDOW
      ) || {
        total: 0
      }

    return Number(row.total || 0)
  }

  function isDatacenterProviderLimited(datacenterLimitKey, network) {
    return (
      isDatacenterPolicyActive() &&
      getDatacenterProviderCount(datacenterLimitKey, network) >=
      DATACENTER_PROVIDER_LIMIT
    )
  }

  function notifyDatacenterFaucetDisabled({
    ip,
    network,
    intel
  }) {
    logThreat(
      ip,
      network,
      "datacenter-faucet-disabled",
      intel.datacenterProvider || intel.org || intel.asn || "unknown"
    )

    safeNotify("notifyThreat", {
      type: "datacenter-faucet-disabled",
      ip,
      network,
      detail: "datacenter faucet disabled",
      provider: intel.org || intel.provider || "",
      asn: intel.asn || "",
      country: intel.country || intel.countryCode || "",
      city: intel.city || ""
    })
  }

  function observeDatacenterRequest({
    ip,
    network,
    datacenterProvider
  }) {
    logThreat(
      ip,
      network,
      "datacenter-ip",
      datacenterProvider
    )
  }

  function handleDatacenterRequest({
    ip,
    network,
    intel,
    datacenterProvider,
    datacenterLimitKey
  }) {
    const providerCount =
      getDatacenterProviderCount(
        datacenterLimitKey,
        network
      )

    observeDatacenterRequest({
      ip,
      network,
      datacenterProvider
    })

    if (providerCount < DATACENTER_PROVIDER_LIMIT) {
      return {
        blocked: false,
        providerCount
      }
    }

    logThreat(
      ip,
      network,
      "provider-limit",
      datacenterLimitKey
    )

    safeNotify(
      "notifyProviderLimit",
      {
        provider: datacenterProvider,
        providerOrg: intel.org || "",
        asn: intel.asn || "",
        limitKey: datacenterLimitKey,
        ip,
        network,
        country: intel.country,
        city: intel.city,
        requestCount: providerCount,
        limit: DATACENTER_PROVIDER_LIMIT
      }
    )

    return {
      blocked: true,
      code: "PROVIDER_LIMIT",
      providerCount
    }
  }

  function recordProviderLimitIfNeeded({
    intel,
    datacenterLimitKey,
    datacenterProvider,
    ip,
    network
  }) {
    if (
      !intel.isDatacenter ||
      !isDatacenterProviderLimited(
        datacenterLimitKey,
        network
      )
    ) {
      return false
    }

    logThreat(
      ip,
      network,
      "provider-limit",
      datacenterLimitKey
    )

    safeNotify(
      "notifyProviderLimit",
      {
        provider: datacenterProvider,
        providerOrg: intel.org || "",
        asn: intel.asn || "",
        limitKey: datacenterLimitKey,
        ip,
        network,
        country: intel.country,
        city: intel.city,
        requestCount: getDatacenterProviderCount(
          datacenterLimitKey,
          network
        ),
        limit: DATACENTER_PROVIDER_LIMIT
      }
    )

    return true
  }

  function analyze({
    ip,
    network,
    intel,
    datacenterProvider,
    datacenterLimitKey,
    stage = "limit"
  }) {
    if (stage === "faucet") {
      if (
        intel.isDatacenter &&
        isDatacenterBlocked()
      ) {
        notifyDatacenterFaucetDisabled({
          ip,
          network,
          intel
        })

        return {
          blocked: true,
          code: "DATACENTER_DISABLED",
          statusCode: 200
        }
      }

      if (
        intel.isDatacenter &&
        !isDatacenterPolicyActive()
      ) {
        observeDatacenterRequest({
          ip,
          network,
          datacenterProvider
        })
      }

      return {
        blocked: false
      }
    }

    if (
      intel.isDatacenter &&
      isDatacenterBlocked()
    ) {
      notifyDatacenterFaucetDisabled({
        ip,
        network,
        intel
      })

      return {
        blocked: true,
        code: "DATACENTER_DISABLED",
        statusCode: 200
      }
    }

    if (!intel.isDatacenter) {
      return {
        blocked: false
      }
    }

    if (!isDatacenterPolicyActive()) {
      return {
        blocked: false
      }
    }

    return handleDatacenterRequest({
      ip,
      network,
      intel,
      datacenterProvider,
      datacenterLimitKey
    })
  }

  return {
    analyze,
    getDatacenterPolicyMode,
    isDatacenterPolicyActive,
    isDatacenterBlocked,
    getDatacenterProviderKey,
    getDatacenterCountryKey,
    buildDatacenterLimitKey,
    getDatacenterLimitInfo,
    getDatacenterProviderCount,
    isDatacenterProviderLimited,
    handleDatacenterRequest,
    recordProviderLimitIfNeeded,
    notifyDatacenterFaucetDisabled,
    observeDatacenterRequest
  }
}

module.exports = {
  createDatacenterService
}
