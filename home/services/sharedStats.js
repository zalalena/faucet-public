const fs = require("fs")
const path = require("path")

function createHomeStats({ Database, dataDir, logger = console }) {
  if (typeof Database !== "function") {
    throw new Error("A better-sqlite3 Database constructor is required")
  }

  if (!dataDir) {
    throw new Error("A home statistics data directory is required")
  }

  fs.mkdirSync(dataDir, { recursive: true })

  const db = new Database(path.join(dataDir, "home-stats.db"))
  db.pragma("busy_timeout = 5000")
  db.pragma("journal_mode = WAL")
  db.pragma("synchronous = NORMAL")

  db.exec(`
    CREATE TABLE IF NOT EXISTS homepage_stats (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      total_claims INTEGER NOT NULL DEFAULT 0,
      last_claim_at INTEGER,
      last_claim_network TEXT,
      last_claim_network_name TEXT
    );

    INSERT OR IGNORE INTO homepage_stats (id, total_claims, last_claim_at)
    VALUES (1, 0, NULL);
  `)

  function ensureColumn(name, definition) {
    const columns = db.prepare("PRAGMA table_info(homepage_stats)").all()

    if (columns.some(column => column.name === name)) {
      return
    }

    try {
      db.exec(`ALTER TABLE homepage_stats ADD COLUMN ${name} ${definition}`)
    } catch (error) {
      // Another faucet process may have added the column during startup.
      const refreshed = db.prepare("PRAGMA table_info(homepage_stats)").all()
      if (!refreshed.some(column => column.name === name)) {
        throw error
      }
    }
  }

  ensureColumn("last_claim_network", "TEXT")
  ensureColumn("last_claim_network_name", "TEXT")

  const stmtRecordClaim = db.prepare(`
    UPDATE homepage_stats
    SET
      total_claims = total_claims + 1,
      last_claim_at = CASE
        WHEN last_claim_at IS NULL OR ? > last_claim_at THEN ?
        ELSE last_claim_at
      END,
      last_claim_network = CASE
        WHEN last_claim_at IS NULL OR ? > last_claim_at THEN ?
        ELSE last_claim_network
      END,
      last_claim_network_name = CASE
        WHEN last_claim_at IS NULL OR ? > last_claim_at THEN ?
        ELSE last_claim_network_name
      END
    WHERE id = 1
  `)

  const stmtGetStats = db.prepare(`
    SELECT
      total_claims,
      last_claim_at,
      last_claim_network,
      last_claim_network_name
    FROM homepage_stats
    WHERE id = 1
  `)

  const stmtSeedEvmStats = db.prepare(`
    UPDATE homepage_stats
    SET
      total_claims = ?,
      last_claim_at = CASE
        WHEN last_claim_at IS NULL THEN ?
        WHEN ? IS NULL THEN last_claim_at
        WHEN ? > last_claim_at THEN ?
        ELSE last_claim_at
      END
    WHERE id = 1
    AND total_claims <= 1
  `)

  function recordClaim(input = Date.now()) {
    const options =
      input && typeof input === "object"
        ? input
        : { claimedAt: input }

    const timestamp = Number.isFinite(Number(options.claimedAt))
      ? Math.floor(Number(options.claimedAt))
      : Date.now()
    const network = String(options.network || "").trim() || null
    const networkName = String(options.networkName || "").trim() || null

    try {
      stmtRecordClaim.run(
        timestamp,
        timestamp,
        timestamp,
        network,
        timestamp,
        networkName
      )
      return true
    } catch (error) {
      logger.error("[HOME STATS WRITE ERROR]", error)
      return false
    }
  }

  function getStats() {
    const row = stmtGetStats.get()
    const lastClaimMs = Number(row?.last_claim_at || 0)

    return {
      totalClaims: Number(row?.total_claims || 0),
      lastClaim: lastClaimMs ? new Date(lastClaimMs).toISOString() : null,
      lastClaimNetwork: row?.last_claim_network || null,
      lastClaimNetworkName: row?.last_claim_network_name || null
    }
  }

  function seedFromEvm({ totalClaims = 0, lastClaim = null } = {}) {
    const evmTotal = Math.max(0, Math.floor(Number(totalClaims) || 0))
    const evmLastClaim = lastClaim ? new Date(lastClaim).getTime() : 0

    if (!evmTotal) return false

    const current = stmtGetStats.get()
    const currentTotal = Number(current?.total_claims || 0)
    const currentLastClaim = Number(current?.last_claim_at || 0)

    if (currentTotal > 1) return false

    // The previous deployment could have recorded one first claim before the
    // historic EVM aggregate was seeded. Preserve it only when it is newer
    // than the latest EVM claim, which identifies it as a non-EVM claim.
    const preservedNonEvmClaim =
      currentTotal === 1 && currentLastClaim > evmLastClaim ? 1 : 0

    try {
      stmtSeedEvmStats.run(
        evmTotal + preservedNonEvmClaim,
        evmLastClaim || null,
        evmLastClaim || null,
        evmLastClaim || null,
        evmLastClaim || null
      )
      return true
    } catch (error) {
      logger.error("[HOME STATS SEED ERROR]", error)
      return false
    }
  }

  return {
    recordClaim,
    getStats,
    seedFromEvm
  }
}

module.exports = {
  createHomeStats
}
