const fs = require("fs")
const path = require("path")
const Database = require("better-sqlite3")

function createDatabase(rootDir) {
/* =========================
DATA DIRECTORY
========================= */
const dataDir = path.join(rootDir, "data")
fs.mkdirSync(dataDir, { recursive: true })

/* =========================
DATABASE
========================= */
const db = new Database(path.join(dataDir, "faucet.db"))

/* =========================
DATABASE PRAGMA
========================= */
db.pragma("journal_mode = WAL")
db.pragma("synchronous = NORMAL")
db.pragma("foreign_keys = ON")
db.pragma("temp_store = MEMORY")

/* =========================
TABLE INIT
========================= */
db.exec(`
CREATE TABLE IF NOT EXISTS claims (
  address TEXT,
  network TEXT,
  count INTEGER,
  last INTEGER,
  day TEXT,
  PRIMARY KEY(address, network)
);

CREATE TABLE IF NOT EXISTS stats (
  network TEXT PRIMARY KEY,
  totalClaims INTEGER DEFAULT 0,
  totalETH REAL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ip_logs (
  ip TEXT,
  count INTEGER,
  day TEXT,
  PRIMARY KEY(ip, day)
);

CREATE TABLE IF NOT EXISTS datacenter_provider_logs (
  provider TEXT,
  network TEXT,
  txhash TEXT,
  created_at INTEGER,
  PRIMARY KEY(provider, network, txhash)
);

CREATE TABLE IF NOT EXISTS asn_logs (
  asn TEXT,
  address TEXT,
  day TEXT,
  created_at INTEGER,
  PRIMARY KEY(asn, address, day)
);

CREATE TABLE IF NOT EXISTS ip_cache (
  ip TEXT PRIMARY KEY,
  org TEXT,
  asn TEXT,
  country TEXT,
  country_code TEXT,
  city TEXT,
  region TEXT,
  provider TEXT,
  source TEXT,
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS proxy_ip_states (
  ip TEXT PRIMARY KEY,
  mini_claims INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  blocked_until INTEGER NOT NULL DEFAULT 0,
  source TEXT,
  proxy_type TEXT,
  risk_score INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  address TEXT,
  ip TEXT,
  raw_ip TEXT,
  network TEXT,
  txhash TEXT,
  amount REAL,
  rpc_used TEXT,
  asn TEXT,
  provider TEXT,
  country TEXT,
  country_code TEXT,
  city TEXT,
  response_time INTEGER,
  user_agent TEXT,
  reward_type TEXT,
  status TEXT,
  success_day TEXT,
  daily_success_number INTEGER,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS network_adaptive_states (
  network TEXT PRIMARY KEY,
  level INTEGER NOT NULL DEFAULT 0,
  cooldown_until INTEGER NOT NULL DEFAULT 0,
  escalation_expires_at INTEGER NOT NULL DEFAULT 0,
  last_triggered_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_adaptive_country_states (
  network TEXT NOT NULL,
  country TEXT NOT NULL,
  level INTEGER NOT NULL DEFAULT 0,
  cooldown_until INTEGER NOT NULL DEFAULT 0,
  escalation_expires_at INTEGER NOT NULL DEFAULT 0,
  last_triggered_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(network, country)
);

CREATE TABLE IF NOT EXISTS network_adaptive_country_blocks (
  network TEXT NOT NULL,
  country TEXT NOT NULL,
  blocked_until INTEGER NOT NULL,
  triggered_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(network, country)
);

CREATE INDEX IF NOT EXISTS idx_network_adaptive_country_blocks_until
ON network_adaptive_country_blocks(blocked_until);
CREATE INDEX IF NOT EXISTS idx_network_adaptive_country_states_cooldown
ON network_adaptive_country_states(cooldown_until);

CREATE TABLE IF NOT EXISTS threat_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT,
  network TEXT,
  type TEXT,
  detail TEXT,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS campaign_logs (
  id TEXT PRIMARY KEY,
  fingerprint TEXT,
  country TEXT,
  provider TEXT,
  asn TEXT,
  started_at INTEGER,
  updated_at INTEGER,
  last_state TEXT,
  attack_score INTEGER,
  campaign_confidence INTEGER,
  unique_wallets INTEGER,
  unique_ips INTEGER
);

CREATE TABLE IF NOT EXISTS historical_reputation (
  network TEXT NOT NULL DEFAULT 'global',
  country TEXT NOT NULL,
  provider TEXT NOT NULL,
  score INTEGER DEFAULT 0,
  state TEXT DEFAULT 'NORMAL',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expire_at INTEGER NOT NULL,
  PRIMARY KEY(network, country, provider)
);

CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  network TEXT NOT NULL,
  display_name TEXT NOT NULL,
  email TEXT,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  ip TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL,
  approved_at INTEGER,
  rejected_at INTEGER,
  deleted_at INTEGER,
  restored_at INTEGER,
  previous_status TEXT,
  parent_id INTEGER,
  CHECK(status IN ('pending', 'approved', 'rejected', 'deleted')),
  FOREIGN KEY(parent_id) REFERENCES comments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS comment_moderation_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  comment_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE,
  CHECK(action IN ('approve', 'reject'))
);

CREATE TABLE IF NOT EXISTS comment_reply_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  comment_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS app_migrations (
  name TEXT PRIMARY KEY,
  applied_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_claim_logs_ip ON claim_logs(ip);
CREATE INDEX IF NOT EXISTS idx_claim_logs_address ON claim_logs(address);
CREATE INDEX IF NOT EXISTS idx_claim_logs_created ON claim_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_claim_logs_status_created ON claim_logs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_threat_logs_ip ON threat_logs(ip);
CREATE INDEX IF NOT EXISTS idx_campaign_logs_updated ON campaign_logs(updated_at);
CREATE INDEX IF NOT EXISTS idx_asn_logs_day ON asn_logs(day);
CREATE INDEX IF NOT EXISTS idx_ip_cache_updated ON ip_cache(updated_at);
CREATE INDEX IF NOT EXISTS idx_proxy_ip_states_blocked_until
ON proxy_ip_states(blocked_until);
CREATE INDEX IF NOT EXISTS idx_datacenter_provider_logs_provider
ON datacenter_provider_logs(provider, network, created_at);
CREATE INDEX IF NOT EXISTS idx_historical_reputation_expire
ON historical_reputation(expire_at);
CREATE INDEX IF NOT EXISTS idx_comment_moderation_lookup
ON comment_moderation_tokens(token_hash, action, expires_at, used_at);
CREATE INDEX IF NOT EXISTS idx_comment_reply_tokens_lookup
ON comment_reply_tokens(token_hash, expires_at, used_at);
`)

/* =========================
ALTER SAFE
========================= */
function safeAlter(sql) {
  try {
    db.prepare(sql).run()
  } catch (err) {
    if (!String(err.message).includes("duplicate column")) {
      console.error("[DB MIGRATION ERROR]", err)
    }
  }
}

safeAlter("ALTER TABLE claim_logs ADD COLUMN raw_ip TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN rpc_used TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN asn TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN provider TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN country TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN country_code TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN city TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN response_time INTEGER")
safeAlter("ALTER TABLE claim_logs ADD COLUMN client_hints TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN reward_type TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN campaign_id TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN success_day TEXT")
safeAlter("ALTER TABLE claim_logs ADD COLUMN daily_success_number INTEGER")
safeAlter("ALTER TABLE threat_logs ADD COLUMN campaign_id TEXT")
safeAlter("ALTER TABLE ip_cache ADD COLUMN country_code TEXT")
safeAlter("ALTER TABLE ip_cache ADD COLUMN region TEXT")
safeAlter("ALTER TABLE comments ADD COLUMN deleted_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN restored_at INTEGER")
safeAlter("ALTER TABLE comments ADD COLUMN previous_status TEXT")
safeAlter("ALTER TABLE comments ADD COLUMN parent_id INTEGER")

function resetLegacyAdaptiveState() {
  const migrationName = "adaptive-network-cooldown-country-block-v6"
  const stmtGetMigration = db.prepare(`
    SELECT 1
    FROM app_migrations
    WHERE name = ?
  `)
  const stmtMarkMigration = db.prepare(`
    INSERT INTO app_migrations(name, applied_at)
    VALUES(?, ?)
  `)

  const apply = db.transaction(() => {
    if (stmtGetMigration.get(migrationName)) {
      return false
    }

    // Earlier policies used either global punishment or per-country thresholds.
    // Neither state is valid for the country-participant burst policy.
    db.prepare("DELETE FROM network_adaptive_states").run()
    db.prepare("DELETE FROM network_adaptive_country_states").run()
    db.prepare("DELETE FROM network_adaptive_country_blocks").run()
    stmtMarkMigration.run(migrationName, Date.now())
    return true
  })

  if (apply()) {
    console.log("[DB MIGRATION] Reset legacy adaptive penalty state")
  }
}

resetLegacyAdaptiveState()

function migrateCommentsDeletedStatus() {
  const table =
    db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'comments'").get()

  if (!table?.sql || table.sql.includes("'deleted'")) {
    return
  }

  const tx = db.transaction(() => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS comments_next (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        display_name TEXT NOT NULL,
        email TEXT,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        ip TEXT,
        user_agent TEXT,
        created_at INTEGER NOT NULL,
        approved_at INTEGER,
        rejected_at INTEGER,
        deleted_at INTEGER,
        restored_at INTEGER,
        previous_status TEXT,
        parent_id INTEGER,
        CHECK(status IN ('pending', 'approved', 'rejected', 'deleted')),
        FOREIGN KEY(parent_id) REFERENCES comments_next(id) ON DELETE CASCADE
      );

      INSERT OR IGNORE INTO comments_next(
        id,
        network,
        display_name,
        email,
        message,
        status,
        ip,
        user_agent,
        created_at,
        approved_at,
        rejected_at,
        deleted_at,
        restored_at,
        previous_status,
        parent_id
      )
      SELECT
        id,
        network,
        display_name,
        email,
        message,
        status,
        ip,
        user_agent,
        created_at,
        approved_at,
        rejected_at,
        deleted_at,
        restored_at,
        previous_status,
        parent_id
      FROM comments;

      DROP TABLE comments;
      ALTER TABLE comments_next RENAME TO comments;
    `)
  })

  tx()
}

migrateCommentsDeletedStatus()

db.exec(`
CREATE INDEX IF NOT EXISTS idx_comments_public
ON comments(network, status, parent_id, created_at);

CREATE INDEX IF NOT EXISTS idx_comments_created
ON comments(created_at);

CREATE INDEX IF NOT EXISTS idx_comments_parent
ON comments(parent_id, status, created_at);
`)

function migrateHistoricalReputationNetwork() {
  const columns =
    db.prepare("PRAGMA table_info(historical_reputation)").all()

  const hasNetwork =
    columns.some(column => column.name === "network")

  const networkPk =
    columns.find(column => column.name === "network")?.pk || 0

  if (hasNetwork && networkPk === 1) {
    return
  }

  const tx = db.transaction(() => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS historical_reputation_next (
        network TEXT NOT NULL DEFAULT 'global',
        country TEXT NOT NULL,
        provider TEXT NOT NULL,
        score INTEGER DEFAULT 0,
        state TEXT DEFAULT 'NORMAL',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expire_at INTEGER NOT NULL,
        PRIMARY KEY(network, country, provider)
      );

      INSERT OR IGNORE INTO historical_reputation_next(
        network,
        country,
        provider,
        score,
        state,
        created_at,
        updated_at,
        expire_at
      )
      SELECT
        'global',
        country,
        provider,
        score,
        state,
        created_at,
        updated_at,
        expire_at
      FROM historical_reputation;

      DROP TABLE historical_reputation;
      ALTER TABLE historical_reputation_next RENAME TO historical_reputation;
    `)
  })

  tx()
}

migrateHistoricalReputationNetwork()

function tableExists(name) {
  return !!db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(name)
}

function migrateNetworkIds() {
  const migrations = [
    ["0g", "0g-galileo"],
    ["trex", "t-rex"]
  ]

  const tx = db.transaction(() => {
    for (const [from, to] of migrations) {
      if (tableExists("stats")) {
        db.prepare(`
          INSERT INTO stats(network, totalClaims, totalETH)
          SELECT ?, totalClaims, totalETH
          FROM stats
          WHERE network = ?
          ON CONFLICT(network)
          DO UPDATE SET
            totalClaims = stats.totalClaims + excluded.totalClaims,
            totalETH = stats.totalETH + excluded.totalETH
        `).run(to, from)

        db.prepare("DELETE FROM stats WHERE network = ?").run(from)
      }

      if (tableExists("claims")) {
        db.prepare(`
          INSERT INTO claims(address, network, count, last, day)
          SELECT address, ?, count, last, day
          FROM claims
          WHERE network = ?
          ON CONFLICT(address, network)
          DO UPDATE SET
            count = CASE
              WHEN claims.day = excluded.day
              THEN MAX(claims.count, excluded.count)
              WHEN claims.last >= excluded.last
              THEN claims.count
              ELSE excluded.count
            END,
            last = MAX(claims.last, excluded.last),
            day = CASE
              WHEN claims.last >= excluded.last
              THEN claims.day
              ELSE excluded.day
            END
        `).run(to, from)

        db.prepare("DELETE FROM claims WHERE network = ?").run(from)
      }

      for (const table of ["claim_logs", "threat_logs", "comments"]) {
        if (tableExists(table)) {
          db.prepare(`UPDATE ${table} SET network = ? WHERE network = ?`)
            .run(to, from)
        }
      }

      if (tableExists("datacenter_provider_logs")) {
        db.prepare(`
          INSERT OR IGNORE INTO datacenter_provider_logs(
            provider,
            network,
            txhash,
            created_at
          )
          SELECT provider, ?, txhash, created_at
          FROM datacenter_provider_logs
          WHERE network = ?
        `).run(to, from)

        db.prepare("DELETE FROM datacenter_provider_logs WHERE network = ?")
          .run(from)
      }

      if (tableExists("historical_reputation")) {
        db.prepare(`
          INSERT INTO historical_reputation(
            network,
            country,
            provider,
            score,
            state,
            created_at,
            updated_at,
            expire_at
          )
          SELECT
            ?,
            country,
            provider,
            score,
            state,
            created_at,
            updated_at,
            expire_at
          FROM historical_reputation
          WHERE network = ?
          ON CONFLICT(network, country, provider)
          DO UPDATE SET
            score = MAX(historical_reputation.score, excluded.score),
            state = excluded.state,
            updated_at = MAX(historical_reputation.updated_at, excluded.updated_at),
            expire_at = MAX(historical_reputation.expire_at, excluded.expire_at)
        `).run(to, from)

        db.prepare("DELETE FROM historical_reputation WHERE network = ?")
          .run(from)
      }
    }
  })

  tx()
}

migrateNetworkIds()

db.exec(`
CREATE INDEX IF NOT EXISTS idx_claim_logs_country
ON claim_logs(network, country, created_at);

CREATE INDEX IF NOT EXISTS idx_claim_logs_network_status_created
ON claim_logs(network, status, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_claim_logs_success_day_number
ON claim_logs(success_day, daily_success_number)
WHERE status = 'success'
AND success_day IS NOT NULL
AND daily_success_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_historical_reputation_expire
ON historical_reputation(expire_at);
`)

/* =========================
PREPARED STATEMENTS
========================= */
const stmtGetClaim = db.prepare(`
  SELECT * FROM claims
  WHERE address = ?
  AND network = ?
`)

const stmtGetIPLog = db.prepare(`
  SELECT * FROM ip_logs
  WHERE ip = ?
  AND day = ?
`)

const stmtCountDatacenterProviderLog = db.prepare(`
  SELECT COUNT(*) as total
  FROM datacenter_provider_logs
  WHERE provider = ?
  AND (? = '' OR network = ?)
  AND created_at >= ?
`)

const stmtInsertDatacenterProviderLog = db.prepare(`
  INSERT OR IGNORE INTO datacenter_provider_logs(
    provider,
    network,
    txhash,
    created_at
  )
  VALUES(?, ?, ?, ?)
`)

const stmtUpsertClaim = db.prepare(`
  INSERT OR REPLACE INTO claims(address, network, count, last, day)
  VALUES(?, ?, ?, ?, ?)
`)

const stmtUpsertIPLog = db.prepare(`
  INSERT OR REPLACE INTO ip_logs(ip, count, day)
  VALUES(?, ?, ?)
`)

const stmtInsertThreat = db.prepare(`
  INSERT INTO threat_logs(ip, network, type, detail, created_at, campaign_id)
  VALUES(?, ?, ?, ?, ?, ?)
`)

const stmtUpsertCampaignLog = db.prepare(`
  INSERT INTO campaign_logs(
    id,
    fingerprint,
    country,
    provider,
    asn,
    started_at,
    updated_at,
    last_state,
    attack_score,
    campaign_confidence,
    unique_wallets,
    unique_ips
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(id)
  DO UPDATE SET
    fingerprint = excluded.fingerprint,
    country = excluded.country,
    provider = excluded.provider,
    asn = excluded.asn,
    updated_at = excluded.updated_at,
    last_state = excluded.last_state,
    attack_score = excluded.attack_score,
    campaign_confidence = excluded.campaign_confidence,
    unique_wallets = excluded.unique_wallets,
    unique_ips = excluded.unique_ips
`)

const stmtInsertASNLog = db.prepare(`
  INSERT OR IGNORE INTO asn_logs(asn, address, day, created_at)
  VALUES(?, ?, ?, ?)
`)

const stmtCountASNLog = db.prepare(`
  SELECT COUNT(DISTINCT address) as total
  FROM asn_logs
  WHERE asn = ?
  AND day = ?
`)

const stmtGetIPCache = db.prepare(`
  SELECT *
  FROM ip_cache
  WHERE ip = ?
`)

const stmtUpsertIPCache = db.prepare(`
  INSERT INTO ip_cache(
    ip,
    org,
    asn,
    country,
    country_code,
    city,
    region,
    provider,
    source,
    updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(ip)
  DO UPDATE SET
    org = excluded.org,
    asn = excluded.asn,
    country = excluded.country,
    country_code = excluded.country_code,
    city = excluded.city,
    region = excluded.region,
    provider = excluded.provider,
    source = excluded.source,
    updated_at = excluded.updated_at
`)

const stmtGetProxyIPState = db.prepare(`
  SELECT *
  FROM proxy_ip_states
  WHERE ip = ?
`)

const stmtUpsertProxyIPState = db.prepare(`
  INSERT INTO proxy_ip_states(
    ip, mini_claims, window_started_at, last_seen_at, blocked_until,
    source, proxy_type, risk_score, updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(ip)
  DO UPDATE SET
    mini_claims = excluded.mini_claims,
    window_started_at = excluded.window_started_at,
    last_seen_at = excluded.last_seen_at,
    blocked_until = excluded.blocked_until,
    source = excluded.source,
    proxy_type = excluded.proxy_type,
    risk_score = excluded.risk_score,
    updated_at = excluded.updated_at
`)

const stmtInsertClaimLog = db.prepare(`
  INSERT INTO claim_logs(
    address,
    ip,
    raw_ip,
    network,
    txhash,
    amount,
    rpc_used,
    asn,
    provider,
    country,
    country_code,
    city,
    response_time,
    user_agent,
    client_hints,
    reward_type,
    status,
    campaign_id,
    success_day,
    daily_success_number,
    created_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`)

const stmtGetNetworkAdaptiveState = db.prepare(`
  SELECT *
  FROM network_adaptive_states
  WHERE network = ?
`)

const stmtUpsertNetworkAdaptiveState = db.prepare(`
  INSERT INTO network_adaptive_states(
    network, level, cooldown_until, escalation_expires_at,
    last_triggered_at, updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?)
  ON CONFLICT(network)
  DO UPDATE SET
    level = excluded.level,
    cooldown_until = excluded.cooldown_until,
    escalation_expires_at = excluded.escalation_expires_at,
    last_triggered_at = excluded.last_triggered_at,
    updated_at = excluded.updated_at
`)

const stmtGetNetworkAdaptiveCountryState = db.prepare(`
  SELECT *
  FROM network_adaptive_country_states
  WHERE network = ?
  AND country = ?
`)

const stmtUpsertNetworkAdaptiveCountryState = db.prepare(`
  INSERT INTO network_adaptive_country_states(
    network, country, level, cooldown_until, escalation_expires_at,
    last_triggered_at, updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(network, country)
  DO UPDATE SET
    level = excluded.level,
    cooldown_until = excluded.cooldown_until,
    escalation_expires_at = excluded.escalation_expires_at,
    last_triggered_at = excluded.last_triggered_at,
    updated_at = excluded.updated_at
`)

const stmtGetNetworkAdaptiveCountryBlock = db.prepare(`
  SELECT *
  FROM network_adaptive_country_blocks
  WHERE network = ?
  AND country = ?
`)

const stmtUpsertNetworkAdaptiveCountryBlock = db.prepare(`
  INSERT INTO network_adaptive_country_blocks(
    network, country, blocked_until, triggered_at, created_at, updated_at
  )
  VALUES(?, ?, ?, ?, ?, ?)
  ON CONFLICT(network, country)
  DO UPDATE SET
    blocked_until = excluded.blocked_until,
    triggered_at = excluded.triggered_at,
    updated_at = excluded.updated_at
`)

const stmtGetRecentSuccessfulNetworkClaims = db.prepare(`
  SELECT created_at, country, country_code
  FROM claim_logs
  WHERE network = ?
  AND status = 'success'
  AND created_at >= ?
  ORDER BY created_at DESC
  LIMIT ?
`)

const stmtGetRecentSuccessfulCountryClaims = db.prepare(`
  SELECT created_at
  FROM claim_logs
  WHERE network = ?
  AND country_code = ?
  AND status = 'success'
  AND created_at >= ?
  ORDER BY created_at DESC
  LIMIT ?
`)

const stmtNextDailySuccessNumber = db.prepare(`
  SELECT COUNT(*) + 1 AS next
  FROM claim_logs
  WHERE status = 'success'
  AND DATE(
    datetime(
      created_at / 1000,
      'unixepoch',
      '+7 hours'
    )
  ) = ?
`)

const stmtUpsertStats = db.prepare(`
  INSERT INTO stats(network, totalClaims, totalETH)
  VALUES(?, 1, ?)
  ON CONFLICT(network)
  DO UPDATE SET
    totalClaims = totalClaims + 1,
    totalETH = totalETH + excluded.totalETH
`)

const stmtGetCampaignLogId = db.prepare(`
  SELECT id FROM campaign_logs
  WHERE id = ?
`)

const stmtDeleteOldClaimLogs = db.prepare(`
  DELETE FROM claim_logs
  WHERE created_at < ?
`)

const stmtDeleteOldThreatLogs = db.prepare(`
  DELETE FROM threat_logs
  WHERE created_at < ?
`)

const stmtDeleteOldDatacenterProviderLogs = db.prepare(`
  DELETE FROM datacenter_provider_logs
  WHERE created_at < ?
`)

const stmtDeleteOldIPCache = db.prepare(`
  DELETE FROM ip_cache
  WHERE updated_at < ?
`)

const stmtDeleteOldAutoRefillLogs = db.prepare(`
  DELETE FROM auto_refill_logs
  WHERE created_at < ?
`)

const stmtDeleteOldASNLogs = db.prepare(`
  DELETE FROM asn_logs
  WHERE created_at < ?
`)

const stmtDeleteExpiredNetworkAdaptiveStates = db.prepare(`
  DELETE FROM network_adaptive_states
  WHERE cooldown_until <= ?
  AND escalation_expires_at <= ?
`)

const stmtDeleteExpiredNetworkAdaptiveCountryStates = db.prepare(`
  DELETE FROM network_adaptive_country_states
  WHERE cooldown_until <= ?
  AND escalation_expires_at <= ?
`)

const stmtDeleteExpiredNetworkAdaptiveCountryBlocks = db.prepare(`
  DELETE FROM network_adaptive_country_blocks
  WHERE blocked_until <= ?
`)

const stmtGetAverageResponse = db.prepare(`
  SELECT AVG(response_time) AS avg
  FROM (
    SELECT response_time
    FROM claim_logs
    WHERE network = ?
    AND status = 'success'
    ORDER BY created_at DESC
    LIMIT 100
  )
`)

const stmtGetStats = db.prepare(`
  SELECT * FROM stats
  WHERE network = ?
`)

const stmtGetGlobalStats = db.prepare(`
  SELECT
    COALESCE((SELECT SUM(totalClaims) FROM stats), 0) AS totalClaims,
    (
      SELECT MAX(created_at)
      FROM claim_logs
      WHERE status = 'success'
    ) AS lastClaim
`)

const stmtGetHistoricalReputation = db.prepare(`
  SELECT *
  FROM historical_reputation
  WHERE network = ?
  AND country = ?
  AND provider = ?
  AND expire_at > ?
`)

const stmtUpsertHistoricalReputation = db.prepare(`
  INSERT INTO historical_reputation(
    network,
    country,
    provider,
    score,
    state,
    created_at,
    updated_at,
    expire_at
  )
  VALUES(?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(network, country, provider)
  DO UPDATE SET
    score = excluded.score,
    state = excluded.state,
    updated_at = excluded.updated_at,
    expire_at = excluded.expire_at
`)

const stmtDeleteExpiredHistoricalReputation = db.prepare(`
  DELETE FROM historical_reputation
  WHERE expire_at <= ?
`)

function getCampaignLogId(id) {
  return stmtGetCampaignLogId.get(id)
}

function cleanupOldLogs({
  expired,
  datacenterExpired,
  ipCacheExpired,
  reputationExpired,
  adaptiveExpired
}) {
  stmtDeleteOldClaimLogs.run(expired)
  stmtDeleteOldThreatLogs.run(expired)
  stmtDeleteOldDatacenterProviderLogs.run(datacenterExpired)
  stmtDeleteOldIPCache.run(ipCacheExpired)
  stmtDeleteOldAutoRefillLogs.run(expired)

  if (adaptiveExpired) {
    stmtDeleteExpiredNetworkAdaptiveStates.run(adaptiveExpired, adaptiveExpired)
    stmtDeleteExpiredNetworkAdaptiveCountryStates.run(
      adaptiveExpired,
      adaptiveExpired
    )
    stmtDeleteExpiredNetworkAdaptiveCountryBlocks.run(adaptiveExpired)
  }

  if (reputationExpired) {
    stmtDeleteExpiredHistoricalReputation.run(reputationExpired)
  }
}

function cleanupOldASNLogs(expired) {
  stmtDeleteOldASNLogs.run(expired)
}

function getAverageResponse(network) {
  return stmtGetAverageResponse.get(network)
}

function getStats(network) {
  return stmtGetStats.get(network)
}

function getGlobalStats() {
  return stmtGetGlobalStats.get()
}

function nextDailySuccessNumber(day) {
  const row = stmtNextDailySuccessNumber.get(day)
  return Number(row?.next || 1)
}


  return {
    db,
    stmtGetClaim,
    stmtGetIPLog,
    stmtCountDatacenterProviderLog,
    stmtInsertDatacenterProviderLog,
    stmtUpsertClaim,
    stmtUpsertIPLog,
    stmtInsertThreat,
    stmtUpsertCampaignLog,
    stmtInsertASNLog,
    stmtCountASNLog,
    stmtGetIPCache,
    stmtUpsertIPCache,
    stmtGetProxyIPState,
    stmtUpsertProxyIPState,
    stmtInsertClaimLog,
    stmtUpsertStats,
    stmtGetHistoricalReputation,
    stmtUpsertHistoricalReputation,
    stmtDeleteExpiredHistoricalReputation,
    nextDailySuccessNumber,
    getCampaignLogId,
    cleanupOldLogs,
    stmtGetNetworkAdaptiveState,
    stmtUpsertNetworkAdaptiveState,
    stmtGetNetworkAdaptiveCountryState,
    stmtUpsertNetworkAdaptiveCountryState,
    stmtGetNetworkAdaptiveCountryBlock,
    stmtUpsertNetworkAdaptiveCountryBlock,
    stmtGetRecentSuccessfulNetworkClaims,
    stmtGetRecentSuccessfulCountryClaims,
    cleanupOldASNLogs,
    getAverageResponse,
    getStats,
    getGlobalStats
  }
}

module.exports = {
  createDatabase
}
