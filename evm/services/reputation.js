/* =========================
ADAPTIVE FRONT GATE REPUTATION
========================= */
function createReputationService({
  db,
  now = Date.now,
  notifyRestriction = () => {}
}) {
  const CAPTCHA_MODE = Object.freeze({
    TURNSTILE: 1,
    GATE_HCAPTCHA: 2
  })

  const REPUTATION_REASON = {
    CAPTCHA_FAIL: "CAPTCHA_FAIL",
    TURNSTILE_FAIL: "TURNSTILE_FAIL",
    CAMPAIGN_ATTACK: "CAMPAIGN_ATTACK",
    DATACENTER_ABUSE: "DATACENTER_ABUSE",
    ASN_ABUSE: "ASN_ABUSE"
  }

  const REPUTATION_REASON_LABEL = {
    [REPUTATION_REASON.CAPTCHA_FAIL]: "Repeated CAPTCHA FAIL",
    [REPUTATION_REASON.TURNSTILE_FAIL]: "Repeated Turnstile FAIL",
    [REPUTATION_REASON.CAMPAIGN_ATTACK]: "Campaign attack pattern",
    [REPUTATION_REASON.DATACENTER_ABUSE]: "Datacenter abuse",
    [REPUTATION_REASON.ASN_ABUSE]: "ASN abuse"
  }

  const CAPTCHA_THRESHOLD = Math.max(
    1,
    Number(process.env.REPUTATION_CAPTCHA_THRESHOLD || 10)
  )

  const RECOVERY_MEMORY_COUNT =
    Math.max(
      0,
      Math.min(
        Number(process.env.REPUTATION_RECOVERY_MEMORY_COUNT || 2),
        CAPTCHA_THRESHOLD - 1
      )
    )

  const WINDOW_MS = Math.max(
    1,
    Number(process.env.REPUTATION_WINDOW_MINUTES || 60)
  ) * 60 * 1000

  const RESTRICT_MS = Math.max(
    1,
    Number(process.env.REPUTATION_RESTRICT_HOURS || 24)
  ) * 60 * 60 * 1000

  const SCOPE_THRESHOLDS = Object.freeze({
    ip: Math.max(3, Number(process.env.REPUTATION_IP_THRESHOLD || CAPTCHA_THRESHOLD)),
    provider: Math.max(8, Number(process.env.REPUTATION_PROVIDER_THRESHOLD || 12)),
    country: Math.max(12, Number(process.env.REPUTATION_COUNTRY_THRESHOLD || 25)),
    network: Math.max(10, Number(process.env.REPUTATION_NETWORK_THRESHOLD || 20)),
    provider_network: Math.max(5, Number(process.env.REPUTATION_PROVIDER_NETWORK_THRESHOLD || 8)),
    country_network: Math.max(8, Number(process.env.REPUTATION_COUNTRY_NETWORK_THRESHOLD || 12))
  })

  db.exec(`
    CREATE TABLE IF NOT EXISTS front_gate_reputation (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip TEXT NOT NULL UNIQUE,
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      captcha_fail_count INTEGER DEFAULT 0,
      window_start INTEGER NOT NULL,
      hcaptcha_until INTEGER DEFAULT 0,
      restricted_until INTEGER DEFAULT 0,
      country TEXT,
      provider TEXT,
      asn TEXT,
      network TEXT,
      reason TEXT,
      reason_code TEXT,
      restriction_count INTEGER DEFAULT 0,
      last_restricted_at INTEGER DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_front_gate_reputation_ip
    ON front_gate_reputation(ip);
    CREATE INDEX IF NOT EXISTS idx_front_gate_reputation_restricted_until
    ON front_gate_reputation(restricted_until);

    CREATE TABLE IF NOT EXISTS front_gate_reputation_scope (
      scope_key TEXT PRIMARY KEY,
      scope_type TEXT NOT NULL,
      scope_value TEXT NOT NULL,
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      score INTEGER DEFAULT 0,
      window_start INTEGER NOT NULL,
      hcaptcha_until INTEGER DEFAULT 0,
      country TEXT,
      provider TEXT,
      asn TEXT,
      network TEXT,
      reason_code TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_front_gate_reputation_scope_type
    ON front_gate_reputation_scope(scope_type, scope_value);

    CREATE INDEX IF NOT EXISTS idx_front_gate_reputation_scope_hcaptcha
    ON front_gate_reputation_scope(hcaptcha_until);
  `)

  function safeAlter(sql) {
    try {
      db.prepare(sql).run()
    } catch (err) {
      if (!String(err.message).includes("duplicate column")) {
        console.error("[REPUTATION MIGRATION ERROR]", err)
      }
    }
  }

  safeAlter("ALTER TABLE front_gate_reputation ADD COLUMN hcaptcha_until INTEGER DEFAULT 0")
  safeAlter("ALTER TABLE front_gate_reputation ADD COLUMN reason_code TEXT")
  safeAlter("ALTER TABLE front_gate_reputation ADD COLUMN restriction_count INTEGER DEFAULT 0")
  safeAlter("ALTER TABLE front_gate_reputation ADD COLUMN last_restricted_at INTEGER DEFAULT 0")
  safeAlter("ALTER TABLE front_gate_reputation_scope ADD COLUMN hcaptcha_until INTEGER DEFAULT 0")

  try {
    db.prepare(`
      CREATE INDEX IF NOT EXISTS idx_front_gate_reputation_hcaptcha_until
      ON front_gate_reputation(hcaptcha_until)
    `).run()
  } catch (err) {
    console.error("[REPUTATION MIGRATION ERROR]", err)
  }

  try {
    db.prepare(`
      UPDATE front_gate_reputation
      SET hcaptcha_until = restricted_until
      WHERE COALESCE(hcaptcha_until, 0) = 0
      AND COALESCE(restricted_until, 0) > 0
    `).run()
  } catch (err) {
    console.error("[REPUTATION MIGRATION ERROR]", err)
  }

  const stmtGetByIP = db.prepare(`
    SELECT *
    FROM front_gate_reputation
    WHERE ip = ?
  `)

  const stmtInsert = db.prepare(`
    INSERT INTO front_gate_reputation(
      ip,
      first_seen,
      last_seen,
      captcha_fail_count,
      window_start,
      hcaptcha_until,
      restricted_until,
      country,
      provider,
      asn,
      network,
      reason,
      reason_code,
      restriction_count,
      last_restricted_at,
      created_at,
      updated_at
    )
    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)

  const stmtUpdate = db.prepare(`
    UPDATE front_gate_reputation
    SET
      last_seen = ?,
      captcha_fail_count = ?,
      window_start = ?,
      hcaptcha_until = ?,
      restricted_until = ?,
      country = ?,
      provider = ?,
      asn = ?,
      network = ?,
      reason = ?,
      reason_code = ?,
      restriction_count = ?,
      last_restricted_at = ?,
      updated_at = ?
    WHERE ip = ?
  `)

  const stmtRecover = db.prepare(`
    UPDATE front_gate_reputation
    SET
      captcha_fail_count = ?,
      window_start = ?,
      hcaptcha_until = 0,
      restricted_until = 0,
      updated_at = ?
    WHERE ip = ?
  `)

  const stmtGetScope = db.prepare(`
    SELECT *
    FROM front_gate_reputation_scope
    WHERE scope_key = ?
  `)

  const stmtInsertScope = db.prepare(`
    INSERT INTO front_gate_reputation_scope(
      scope_key,
      scope_type,
      scope_value,
      first_seen,
      last_seen,
      score,
      window_start,
      hcaptcha_until,
      country,
      provider,
      asn,
      network,
      reason_code,
      created_at,
      updated_at
    )
    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)

  const stmtUpdateScope = db.prepare(`
    UPDATE front_gate_reputation_scope
    SET
      last_seen = ?,
      score = ?,
      window_start = ?,
      hcaptcha_until = ?,
      country = ?,
      provider = ?,
      asn = ?,
      network = ?,
      reason_code = ?,
      updated_at = ?
    WHERE scope_key = ?
  `)

  const stmtRecoverScope = db.prepare(`
    UPDATE front_gate_reputation_scope
    SET
      hcaptcha_until = 0,
      score = ?,
      window_start = ?,
      updated_at = ?
    WHERE scope_key = ?
  `)

  function clean(value) {
    return String(value || "").trim()
  }

  function normalizeScopeValue(value) {
    return clean(value).toLowerCase()
  }

  function buildScopes({ ip, network, country, provider, asn } = {}) {
    const normalizedIP = clean(ip)
    const normalizedNetwork = normalizeScopeValue(network)
    const normalizedCountry = normalizeScopeValue(country)
    const normalizedProvider = normalizeScopeValue(provider)
    const normalizedAsn = normalizeScopeValue(asn)
    const scopes = []

    function add(type, value) {
      const normalizedValue = normalizeScopeValue(value)
      if (!normalizedValue) return
      scopes.push({ type, value: normalizedValue, key: `${type}:${normalizedValue}` })
    }

    add("ip", normalizedIP)
    add("provider", normalizedProvider)
    add("country", normalizedCountry)
    add("network", normalizedNetwork)

    if (normalizedProvider && normalizedNetwork) add("provider_network", `${normalizedProvider}|${normalizedNetwork}`)
    if (normalizedCountry && normalizedNetwork) add("country_network", `${normalizedCountry}|${normalizedNetwork}`)
    if (normalizedAsn && normalizedNetwork) add("provider_network", `${normalizedAsn}|${normalizedNetwork}`)

    return scopes
  }

  function recoverIPIfExpired(row, current, normalizedIP) {
    const activeUntil = Number(row?.hcaptcha_until || row?.restricted_until || 0)
    if (!activeUntil || activeUntil > current) return false

    stmtRecover.run(RECOVERY_MEMORY_COUNT, current, current, normalizedIP)
    return true
  }

  function decideGateCaptcha({ ip, network, country, provider, asn } = {}) {
    const normalizedIP = clean(ip)
    const current = now()

    if (normalizedIP) {
      const row = stmtGetByIP.get(normalizedIP)

      const ipHcaptchaUntil = Number(row?.hcaptcha_until || row?.restricted_until || 0)
      if (ipHcaptchaUntil > current) {
        return {
          captchaMode: CAPTCHA_MODE.GATE_HCAPTCHA,
          mode: CAPTCHA_MODE.GATE_HCAPTCHA,
          reasonCode: row.reason_code || row.reason || REPUTATION_REASON.CAPTCHA_FAIL,
          reason: row.reason || REPUTATION_REASON_LABEL[REPUTATION_REASON.CAPTCHA_FAIL],
          source: "ip",
          until: ipHcaptchaUntil,
          captchaFailCount: Number(row.captcha_fail_count || 0),
          windowMs: WINDOW_MS,
          restrictMs: RESTRICT_MS
        }
      }

      if (ipHcaptchaUntil) recoverIPIfExpired(row, current, normalizedIP)
    }

    for (const scope of buildScopes({ ip: normalizedIP, network, country, provider, asn })) {
      const row = stmtGetScope.get(scope.key)
      if (!row?.hcaptcha_until) continue

      if (Number(row.hcaptcha_until) > current) {
        return {
          captchaMode: CAPTCHA_MODE.GATE_HCAPTCHA,
          mode: CAPTCHA_MODE.GATE_HCAPTCHA,
          reasonCode: row.reason_code || REPUTATION_REASON.CAPTCHA_FAIL,
          reason: REPUTATION_REASON_LABEL[row.reason_code] || REPUTATION_REASON_LABEL[REPUTATION_REASON.CAPTCHA_FAIL],
          source: row.scope_type,
          scopeKey: row.scope_key,
          until: Number(row.hcaptcha_until),
          score: Number(row.score || 0),
          windowMs: WINDOW_MS,
          restrictMs: RESTRICT_MS
        }
      }

      stmtRecoverScope.run(
        Math.max(0, Math.min(Number(row.score || 0), SCOPE_THRESHOLDS[row.scope_type] - 1)),
        current,
        current,
        row.scope_key
      )
    }

    return {
      captchaMode: CAPTCHA_MODE.TURNSTILE,
      mode: CAPTCHA_MODE.TURNSTILE,
      reasonCode: "NORMAL",
      reason: "Normal reputation",
      source: "normal",
      windowMs: WINDOW_MS,
      restrictMs: RESTRICT_MS
    }
  }

  function isRestricted(ip) {
    const decision = decideGateCaptcha({ ip })
    return {
      restricted: false,
      captchaMode: decision.captchaMode,
      mode: decision.mode,
      until: decision.until || 0,
      reasonCode: decision.reasonCode,
      reason: decision.reason,
      captchaFailCount: decision.captchaFailCount || 0,
      windowMs: WINDOW_MS,
      restrictMs: RESTRICT_MS
    }
  }

  function recordScopeFail({ scope, metadata, current, reasonCode }) {
    const threshold = SCOPE_THRESHOLDS[scope.type]
    if (!threshold) return null

    const row = stmtGetScope.get(scope.key)

    if (!row) {
      const hcaptchaUntil = threshold <= 1 ? current + RESTRICT_MS : 0
      stmtInsertScope.run(
        scope.key, scope.type, scope.value,
        current, current, 1, current, hcaptchaUntil,
        metadata.country, metadata.provider, metadata.asn, metadata.network,
        hcaptchaUntil ? reasonCode : "",
        current, current
      )
      return hcaptchaUntil ? { scopeKey: scope.key, score: 1, hcaptchaUntil, threshold } : null
    }

    const active = Number(row.hcaptcha_until || 0) > current
    const inWindow = current - Number(row.window_start || 0) <= WINDOW_MS
    const windowStart = inWindow ? Number(row.window_start || current) : current
    const score = active ? Number(row.score || 0) + 1 : inWindow ? Number(row.score || 0) + 1 : 1

    let hcaptchaUntil = Number(row.hcaptcha_until || 0)
    let activated = false

    if (!active && score >= threshold) {
      hcaptchaUntil = current + RESTRICT_MS
      activated = true
    }

    stmtUpdateScope.run(
      current,
      score,
      windowStart,
      hcaptchaUntil,
      metadata.country || row.country || "",
      metadata.provider || row.provider || "",
      metadata.asn || row.asn || "",
      metadata.network || row.network || "",
      activated ? reasonCode : row.reason_code || "",
      current,
      scope.key
    )

    return activated ? { scopeKey: scope.key, score, hcaptchaUntil, threshold } : null
  }

  function recordScopeFailures({ ip, metadata, current, reasonCode }) {
    const activatedScopes = []

    for (const scope of buildScopes({ ip, ...metadata })) {
      const activated = recordScopeFail({ scope, metadata, current, reasonCode })
      if (activated) activatedScopes.push(activated)
    }

    return activatedScopes
  }

  function reportCaptchaFail({ ip, network, country, provider, asn, timestamp } = {}) {
    const normalizedIP = clean(ip)
    if (!normalizedIP) return { restricted: false }

    const current = Number(timestamp || now())
    const row = stmtGetByIP.get(normalizedIP)
    const reasonCode = REPUTATION_REASON.CAPTCHA_FAIL
    const reason = REPUTATION_REASON_LABEL[reasonCode]
    const metadata = {
      country: clean(country),
      provider: clean(provider),
      asn: clean(asn),
      network: clean(network)
    }

    const activatedScopes = recordScopeFailures({ ip: normalizedIP, metadata, current, reasonCode })

    if (!row) {
      stmtInsert.run(
        normalizedIP, current, current, 1, current, 0, 0,
        metadata.country, metadata.provider, metadata.asn, metadata.network,
        "", "", 0, 0, current, current
      )
      return { restricted: false, captchaFailCount: 1, activatedScopes }
    }

    const activeVerification = Number(row.hcaptcha_until || row.restricted_until || 0) > current
    const inWindow = current - Number(row.window_start || 0) <= WINDOW_MS
    const windowStart = inWindow ? Number(row.window_start || current) : current
    const captchaFailCount = activeVerification
      ? Number(row.captcha_fail_count || 0) + 1
      : inWindow ? Number(row.captcha_fail_count || 0) + 1 : 1

    let hcaptchaUntil = Number(row.hcaptcha_until || row.restricted_until || 0)
    let restrictionCount = Number(row.restriction_count || 0)
    let lastRestrictedAt = Number(row.last_restricted_at || 0)
    let activatedHcaptcha = false

    if (!activeVerification && captchaFailCount >= CAPTCHA_THRESHOLD) {
      hcaptchaUntil = current + RESTRICT_MS
      restrictionCount += 1
      lastRestrictedAt = current
      activatedHcaptcha = true
    }

    stmtUpdate.run(
      current,
      captchaFailCount,
      windowStart,
      hcaptchaUntil,
      hcaptchaUntil,
      metadata.country || row.country || "",
      metadata.provider || row.provider || "",
      metadata.asn || row.asn || "",
      metadata.network || row.network || "",
      activatedHcaptcha ? reasonCode : row.reason || "",
      activatedHcaptcha ? reasonCode : row.reason_code || "",
      restrictionCount,
      lastRestrictedAt,
      current,
      normalizedIP
    )

    if (activatedHcaptcha || activatedScopes.length) {
      const primaryScope = activatedScopes[0] || {}
      notifyRestriction({
        action: "Front Gate hCaptcha",
        reasonCode,
        reason,
        ip: normalizedIP,
        country: metadata.country || row.country || "",
        provider: metadata.provider || row.provider || "",
        asn: metadata.asn || row.asn || "",
        network: metadata.network || row.network || "",
        captchaFailCount,
        verificationCount: restrictionCount,
        scope: primaryScope.scopeKey ? String(primaryScope.scopeKey).split(":")[0] : "ip",
        scopeKey: primaryScope.scopeKey || "ip",
        activatedScopes,
        lastRestrictedAt,
        threshold: CAPTCHA_THRESHOLD,
        windowMs: WINDOW_MS,
        restrictMs: RESTRICT_MS,
        hcaptchaUntil: hcaptchaUntil || primaryScope.hcaptchaUntil
      })
    }

    return {
      restricted: false,
      requiresHcaptcha: activatedHcaptcha || activeVerification || activatedScopes.length > 0,
      activatedHcaptcha,
      until: hcaptchaUntil,
      reasonCode: activatedHcaptcha ? reasonCode : row.reason_code || row.reason || "",
      captchaFailCount,
      verificationCount: restrictionCount,
      lastRestrictedAt,
      threshold: CAPTCHA_THRESHOLD,
      scopeThresholds: SCOPE_THRESHOLDS,
      activatedScopes,
      windowMs: WINDOW_MS,
      restrictMs: RESTRICT_MS
    }
  }

  return {
    CAPTCHA_MODE,
    isRestricted,
    decideGateCaptcha,
    reportCaptchaFail
  }
}

module.exports = {
  createReputationService
}
