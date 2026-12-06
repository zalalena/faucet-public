const crypto = require("crypto")
const express = require("express")
const {
  sendCommentModerationEmail,
  sendCommentReplyEmail
} = require("../services/mail")

const COMMENT_STATUSES = Object.freeze({
  PENDING: "pending",
  APPROVED: "approved",
  REJECTED: "rejected",
  DELETED: "deleted"
})

const ACTIONS = Object.freeze({
  APPROVE: "approve",
  REJECT: "reject",
  DELETE: "delete",
  RESTORE: "restore",
  PERMANENT_DELETE: "permanent_delete"
})

const submitRate = new Map()
const validStatus = new Set(Object.values(COMMENT_STATUSES))
const validActions = new Set(Object.values(ACTIONS))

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
  if (!allowed.length) return true

  const origin = getHeader(req, "origin")
  if (!origin) return true

  return allowed.includes(origin)
}

function validateReferer(req) {
  const allowed = getAllowedOrigins()
  if (!allowed.length) return true

  const referer = getHeader(req, "referer")
  if (!referer) return true

  return allowed.some(origin =>
    String(referer).startsWith(`${origin}/`) ||
    String(referer) === origin
  )
}

function validateRequest(req) {
  return validateOrigin(req) && validateReferer(req)
}

function normalizeNetwork(value = "") {
  const network = String(value || "").trim().toLowerCase()
  return /^[a-z0-9-]{1,40}$/.test(network) ? network : ""
}

function resolveNetwork(value = "", networks = {}) {
  const network = normalizeNetwork(value)
  if (!network) return null

  if (networks[network]) {
    return {
      key: network,
      slug: networks[network].slug || network,
      config: networks[network]
    }
  }

  const foundKey = Object.keys(networks).find(key =>
    normalizeNetwork(networks[key]?.slug) === network
  )

  if (!foundKey) return null

  return {
    key: foundKey,
    slug: networks[foundKey].slug || foundKey,
    config: networks[foundKey]
  }
}

function normalizeText(value = "", max = 200) {
  return String(value || "")
    .replace(/<[^>]*>/g, "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max)
}

function normalizeSearch(value = "") {
  return normalizeText(value, 80)
    .replace(/[%_]/g, "")
    .trim()
}

function normalizeEmail(value = "") {
  const email = String(value || "").trim().toLowerCase()
  if (!email) return ""
  if (email.length > 254) return ""
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : ""
}

function normalizeIP(ip = "") {
  const value = String(ip || "").trim()
  return value.startsWith("::ffff:") ? value.slice(7) : value
}

function tokenHash(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex")
}

function normalizeConfiguredBaseUrl(value = "") {
  let url = String(value || "").trim()

  const markdownLink = url.match(/^\[[^\]]+\]\((https?:\/\/[^)\s]+)\)$/i)
  if (markdownLink) {
    url = markdownLink[1]
  }

  if (url.includes("sui-faucet.zalalena.com") || url.includes("aptos-faucet.zalalena.com")) {
    console.warn("[CONFIG WARNING] PUBLIC_BASE_URL points to a legacy faucet hostname. Using the Movement faucet URL instead.")
    url = url.replaceAll(
      "sui-faucet.zalalena.com",
      "faucet.zalalena.com/movement"
    )
    url = url.replaceAll("aptos-faucet.zalalena.com", "faucet.zalalena.com/movement")
  }

  return url.replace(/\/+$/, "")
}

function getBaseUrl(req) {
  const configured =
    process.env.PUBLIC_BASE_URL ||
    process.env.SITE_URL ||
    process.env.APP_URL

  if (configured) {
    return normalizeConfiguredBaseUrl(configured)
  }

  const protocol = req.headers["x-forwarded-proto"] || req.protocol || "http"
  const host = req.headers["x-forwarded-host"] || req.headers.host
  return `${protocol}://${host}`
}

function safeEqual(a, b) {
  const aBuf = Buffer.from(String(a || ""))
  const bBuf = Buffer.from(String(b || ""))

  if (aBuf.length !== bBuf.length) {
    return false
  }

  return crypto.timingSafeEqual(aBuf, bBuf)
}

function adminCredentialsReady() {
  return !!(
    process.env.ADMIN_COMMENTS_USER &&
    process.env.ADMIN_COMMENTS_PASSWORD
  )
}

function requireAdmin(req, res, next) {
  if (!adminCredentialsReady()) {
    return res.status(503).type("text").send("Admin comments auth is not configured.")
  }

  const header = String(req.headers.authorization || "")
  const match = header.match(/^Basic\s+(.+)$/i)

  if (!match) {
    res.setHeader("WWW-Authenticate", 'Basic realm="ZalalenA Comments"')
    return res.status(401).type("text").send("Authentication required.")
  }

  let decoded = ""
  try {
    decoded = Buffer.from(match[1], "base64").toString("utf8")
  } catch (_) {
    decoded = ""
  }

  const separator = decoded.indexOf(":")
  const user = separator >= 0 ? decoded.slice(0, separator) : ""
  const password = separator >= 0 ? decoded.slice(separator + 1) : ""

  if (
    !safeEqual(user, process.env.ADMIN_COMMENTS_USER) ||
    !safeEqual(password, process.env.ADMIN_COMMENTS_PASSWORD)
  ) {
    res.setHeader("WWW-Authenticate", 'Basic realm="ZalalenA Comments"')
    return res.status(401).type("text").send("Authentication required.")
  }

  return next()
}

function htmlPage(title, message) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <style>
    body{margin:0;background:#050505;color:#f5f5f5;font-family:Arial,sans-serif;display:grid;min-height:100vh;place-items:center}
    main{max-width:420px;padding:32px;text-align:center}
    h1{font-size:22px;margin:0 0 12px}
    p{color:#bdbdbd;line-height:1.6;margin:0}
  </style>
</head>
<body><main><h1>${title}</h1><p>${message}</p></main></body>
</html>`
}

function replyPage(token, basePath = "") {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reply to Comment | ZalalenA Admin</title>
  <style>
    body{margin:0;background:#050505;color:#f5f5f5;font-family:Arial,sans-serif;display:grid;min-height:100vh;place-items:center}
    main{width:min(420px,calc(100% - 32px));padding:30px 0}
    h1{font-size:22px;margin:0 0 14px}
    textarea{width:100%;min-height:150px;border:1px solid #2a2a2a;border-radius:8px;background:#111;color:#fff;padding:12px;font:inherit;resize:vertical}
    button{margin-top:12px;border:0;border-radius:8px;background:#facc15;color:#111;padding:12px 16px;font-weight:700;cursor:pointer}
    p{color:#aaa;line-height:1.6}
  </style>
</head>
<body>
  <main>
    <h1>Reply to Comment</h1>
    <p>Submitting a reply will approve the original message automatically.</p>
    <form method="post" action="${basePath}/comments/reply">
      <input type="hidden" name="token" value="${token}">
      <textarea name="message" minlength="3" maxlength="1000" required placeholder="Write admin reply..."></textarea>
      <button type="submit">Send Reply</button>
    </form>
  </main>
</body>
</html>`
}

function adminPage(asset, basePath = "") {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Community Comments | ZalalenA Admin</title>
  <link rel="stylesheet" href="${asset("/assets/admin-comments.css")}">
</head>
<body>
  <main class="admin-shell">
    <header class="admin-head">
      <p>ZalalenA Admin</p>
      <h1>Community Comments</h1>
    </header>

    <section class="admin-filters" aria-label="Comment filters">
      <select id="adminNetwork">
        <option value="">All Networks</option>
      </select>
      <select id="adminStatus">
        <option value="">All Status</option>
        <option value="pending">Pending</option>
        <option value="approved">Approved</option>
        <option value="rejected">Rejected</option>
        <option value="deleted">Deleted</option>
      </select>
      <input id="adminSearch" placeholder="Search...">
    </section>

    <nav class="status-tabs" aria-label="Status quick filters">
      <button data-status="" class="active">All</button>
      <button data-status="pending">Pending</button>
      <button data-status="approved">Approved</button>
      <button data-status="rejected">Rejected</button>
      <button data-status="deleted">Deleted</button>
    </nav>

    <section id="adminCommentsList" class="comments-list-admin" aria-live="polite"></section>

    <footer class="pager">
      <button id="adminPrev" type="button">Previous</button>
      <span id="adminPageInfo">Page 1</span>
      <button id="adminNext" type="button">Next</button>
    </footer>
  </main>

  <dialog id="confirmDialog">
    <form method="dialog">
      <p id="confirmText">Delete this comment?</p>
      <div>
        <button value="cancel">Cancel</button>
        <button value="confirm" class="danger">Delete</button>
      </div>
    </form>
  </dialog>

  <script>window.__BASE_PATH=${JSON.stringify(basePath)}</script>
  <script src="${asset("/assets/admin-comments.js")}"></script>
</body>
</html>`
}

function cleanupSubmitRate() {
  const now = Date.now()
  const windowMs = Number(process.env.COMMENT_RATE_WINDOW_MS || 10 * 60 * 1000)

  for (const [key, hits] of submitRate) {
    const fresh = hits.filter(time => now - time < windowMs)
    if (fresh.length) submitRate.set(key, fresh)
    else submitRate.delete(key)
  }
}

function isSubmitLimited(ip) {
  cleanupSubmitRate()

  const now = Date.now()
  const windowMs = Number(process.env.COMMENT_RATE_WINDOW_MS || 10 * 60 * 1000)
  const limit = Number(process.env.COMMENT_RATE_LIMIT || 5)
  const key = normalizeIP(ip) || "unknown"
  const hits = (submitRate.get(key) || []).filter(time => now - time < windowMs)

  if (hits.length >= limit) {
    submitRate.set(key, hits)
    return true
  }

  hits.push(now)
  submitRate.set(key, hits)
  return false
}

function toPublicComment(row, replies = []) {
  return {
    id: row.id,
    displayName: row.display_name,
    message: row.message,
    createdAt: new Date(Number(row.created_at)).toISOString(),
    replies
  }
}

function buildPublicTree(rows, limit, offset) {
  const map = new Map()
  const roots = []

  rows.forEach(row => {
    map.set(row.id, {
      ...toPublicComment(row),
      parentId: row.parent_id || null,
      replies: []
    })
  })

  for (const item of map.values()) {
    if (item.parentId && map.has(item.parentId)) {
      map.get(item.parentId).replies.push(item)
    } else if (!item.parentId) {
      roots.push(item)
    }
  }

  roots.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))

  function clean(item) {
    delete item.parentId
    item.replies.forEach(clean)
    return item
  }

  function countVisible(items) {
    return items.reduce((total, item) => total + 1 + countVisible(item.replies), 0)
  }

  return {
    count: countVisible(roots),
    comments: roots.slice(offset, offset + limit).map(clean)
  }
}

function toAdminComment(row, networks) {
  return {
    id: row.id,
    parentId: row.parent_id || null,
    network: row.network,
    networkLabel: networks[row.network]?.name || row.network,
    displayName: row.display_name,
    message: row.message,
    status: row.status,
    isReply: !!row.parent_id,
    createdAt: new Date(Number(row.created_at)).toISOString(),
    approvedAt: row.approved_at ? new Date(Number(row.approved_at)).toISOString() : null,
    rejectedAt: row.rejected_at ? new Date(Number(row.rejected_at)).toISOString() : null,
    deletedAt: row.deleted_at ? new Date(Number(row.deleted_at)).toISOString() : null,
    restoredAt: row.restored_at ? new Date(Number(row.restored_at)).toISOString() : null
  }
}

function notificationSubjectType(parentId) {
  return parentId ? "Reply" : "Comment"
}

function createCommentsRoutes({ db, networks, fetchFn, asset = assetPath => assetPath, basePath = "" }) {
  const router = express.Router()
  router.use(express.urlencoded({ extended: false, limit: "20kb" }))

  const stmtListPublicApproved = db.prepare(`
    SELECT id, parent_id, display_name, message, created_at
    FROM comments
    WHERE network = ?
    AND status = 'approved'
    ORDER BY created_at ASC
    LIMIT 500
  `)

  const stmtGetPublicParent = db.prepare(`
    SELECT id, parent_id, network, status
    FROM comments
    WHERE id = ?
  `)

  const stmtGetAdminReplyTarget = db.prepare(`
    SELECT id, parent_id, network, email, display_name, status
    FROM comments
    WHERE id = ?
  `)

  const stmtInsertComment = db.prepare(`
    INSERT INTO comments(
      network,
      display_name,
      email,
      message,
      status,
      ip,
      user_agent,
      created_at,
      parent_id
    )
    VALUES(?, ?, ?, ?, 'pending', ?, ?, ?, ?)
  `)

  const stmtInsertAdminReply = db.prepare(`
    INSERT INTO comments(
      network,
      display_name,
      email,
      message,
      status,
      ip,
      user_agent,
      created_at,
      parent_id,
      approved_at
    )
    VALUES(?, ?, NULL, ?, 'approved', ?, ?, ?, ?, ?)
  `)

  const stmtInsertModerationToken = db.prepare(`
    INSERT INTO comment_moderation_tokens(
      comment_id,
      action,
      token_hash,
      expires_at,
      created_at
    )
    VALUES(?, ?, ?, ?, ?)
  `)

  const stmtInsertReplyToken = db.prepare(`
    INSERT INTO comment_reply_tokens(
      comment_id,
      token_hash,
      expires_at,
      created_at
    )
    VALUES(?, ?, ?, ?)
  `)

  const stmtGetModerationToken = db.prepare(`
    SELECT
      t.id AS token_id,
      t.comment_id,
      t.action,
      t.expires_at,
      t.used_at,
      c.status,
      c.network,
      c.parent_id,
      c.display_name,
      c.message
    FROM comment_moderation_tokens t
    JOIN comments c ON c.id = t.comment_id
    WHERE t.token_hash = ?
    AND t.action = ?
  `)

  const stmtGetReplyToken = db.prepare(`
    SELECT
      t.id AS token_id,
      t.comment_id,
      t.expires_at,
      t.used_at,
      c.id,
      c.parent_id,
      c.network,
      c.email,
      c.display_name,
      c.status
    FROM comment_reply_tokens t
    JOIN comments c ON c.id = t.comment_id
    WHERE t.token_hash = ?
  `)

  const stmtGetReplyParent = db.prepare(`
    SELECT id, email, display_name, network, status, parent_id
    FROM comments
    WHERE id = ?
  `)

  const stmtUseToken = db.prepare(`
    UPDATE comment_moderation_tokens
    SET used_at = ?
    WHERE id = ?
    AND used_at IS NULL
  `)

  const stmtUseReplyToken = db.prepare(`
    UPDATE comment_reply_tokens
    SET used_at = ?
    WHERE id = ?
    AND used_at IS NULL
  `)

  const stmtApproveComment = db.prepare(`
    UPDATE comments
    SET status = 'approved',
      approved_at = ?,
      rejected_at = NULL,
      restored_at = CASE WHEN previous_status IS NOT NULL THEN ? ELSE restored_at END,
      previous_status = NULL
    WHERE id = ?
    AND status = 'pending'
  `)

  const stmtRejectComment = db.prepare(`
    UPDATE comments
    SET status = 'rejected',
      rejected_at = ?,
      approved_at = NULL,
      restored_at = CASE WHEN previous_status IS NOT NULL THEN ? ELSE restored_at END,
      previous_status = NULL
    WHERE id = ?
    AND status = 'pending'
  `)

  const stmtAdminGetComment = db.prepare(`
    SELECT id, parent_id, network, email, display_name, message, status, previous_status
    FROM comments
    WHERE id = ?
  `)

  const stmtAdminApprove = db.prepare(`
    UPDATE comments
    SET status = 'approved',
      approved_at = ?,
      rejected_at = NULL,
      deleted_at = NULL,
      restored_at = CASE WHEN previous_status IS NOT NULL THEN ? ELSE restored_at END,
      previous_status = NULL
    WHERE id = ?
    AND status = 'pending'
  `)

  const stmtApproveAnyPending = db.prepare(`
    UPDATE comments
    SET status = 'approved',
      approved_at = ?,
      rejected_at = NULL,
      deleted_at = NULL,
      restored_at = CASE WHEN previous_status IS NOT NULL THEN ? ELSE restored_at END,
      previous_status = NULL
    WHERE id = ?
    AND status = 'pending'
  `)

  const stmtAdminReject = db.prepare(`
    UPDATE comments
    SET status = 'rejected',
      rejected_at = ?,
      approved_at = NULL,
      deleted_at = NULL,
      restored_at = CASE WHEN previous_status IS NOT NULL THEN ? ELSE restored_at END,
      previous_status = NULL
    WHERE id = ?
    AND status = 'pending'
  `)

  const stmtAdminDelete = db.prepare(`
    UPDATE comments
    SET status = 'deleted',
      previous_status = status,
      deleted_at = ?,
      restored_at = NULL
    WHERE id = ?
    AND status = 'approved'
  `)

  const stmtAdminRestore = db.prepare(`
    UPDATE comments
    SET status = CASE
        WHEN previous_status IN ('pending', 'approved', 'rejected') THEN previous_status
        ELSE 'approved'
      END,
      restored_at = ?,
      deleted_at = NULL,
      previous_status = NULL
    WHERE id = ?
    AND status = 'deleted'
  `)

  const stmtAdminPermanentDelete = db.prepare(`
    DELETE FROM comments
    WHERE id = ?
  `)

  const stmtAdminDeleteModerationTokens = db.prepare(`
    DELETE FROM comment_moderation_tokens
    WHERE comment_id = ?
  `)

  const stmtAdminDeleteReplyTokens = db.prepare(`
    DELETE FROM comment_reply_tokens
    WHERE comment_id = ?
  `)

  const stmtAdminGetChildComments = db.prepare(`
    SELECT id
    FROM comments
    WHERE parent_id = ?
  `)

  const moderateComment = db.transaction(({ action, hash, now }) => {
    const token = stmtGetModerationToken.get(hash, action)
    if (!token) return { ok: false, reason: "invalid" }
    if (token.used_at) return { ok: false, reason: "used" }
    if (Number(token.expires_at || 0) <= now) return { ok: false, reason: "expired" }
    if (token.status !== COMMENT_STATUSES.PENDING) return { ok: false, reason: "resolved" }

    const tokenResult = stmtUseToken.run(now, token.token_id)
    if (tokenResult.changes !== 1) return { ok: false, reason: "used" }

    const result =
      action === ACTIONS.APPROVE
        ? stmtApproveComment.run(now, now, token.comment_id)
        : stmtRejectComment.run(now, now, token.comment_id)

    if (result.changes !== 1) {
      return { ok: false, reason: "resolved" }
    }

    return {
      ok: true,
      action,
      network: token.network,
      parentId: token.parent_id,
      displayName: token.display_name,
      message: token.message
    }
  })

  const replyFromEmailToken = db.transaction(({ hash, message, ip, userAgent, now }) => {
    const token = stmtGetReplyToken.get(hash)
    if (!token) return { ok: false, reason: "invalid" }
    if (token.used_at) return { ok: false, reason: "used" }
    if (Number(token.expires_at || 0) <= now) return { ok: false, reason: "expired" }
    if (![COMMENT_STATUSES.PENDING, COMMENT_STATUSES.APPROVED].includes(token.status)) {
      return { ok: false, reason: "resolved" }
    }

    const tokenResult = stmtUseReplyToken.run(now, token.token_id)
    if (tokenResult.changes !== 1) return { ok: false, reason: "used" }

    if (token.status === COMMENT_STATUSES.PENDING) {
      stmtApproveAnyPending.run(now, now, token.comment_id)
    }

    const displayName =
      normalizeText(process.env.ADMIN_COMMENTS_DISPLAY_NAME, 80) ||
      "ZalalenA Admin"

    stmtInsertAdminReply.run(
      token.network,
      displayName,
      message,
      ip,
      userAgent,
      now,
      token.comment_id,
      now
    )

    return {
      ok: true,
      network: token.network,
      email: token.email,
      displayName: token.display_name,
      commentId: token.comment_id
    }
  })

  function adminListQuery({ network, status, search, limit, offset }) {
    const where = []
    const args = []

    if (network) {
      where.push("network = ?")
      args.push(network)
    }

    if (status) {
      where.push("status = ?")
      args.push(status)
    }

    if (search) {
      where.push("(display_name LIKE ? OR message LIKE ? OR network LIKE ?)")
      const like = `%${search}%`
      args.push(like, like, like)
    }

    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : ""
    const rows = db.prepare(`
      SELECT
        id,
        parent_id,
        network,
        display_name,
        message,
        status,
        created_at,
        approved_at,
        rejected_at,
        deleted_at,
        restored_at
      FROM comments
      ${whereSql}
      ORDER BY created_at DESC
      LIMIT ?
      OFFSET ?
    `).all(...args, limit, offset)

    const total = db.prepare(`
      SELECT COUNT(*) AS total
      FROM comments
      ${whereSql}
    `).get(...args)

    return {
      rows,
      total: Number(total?.total || 0)
    }
  }

  function deleteCommentTree(id) {
    const children = stmtAdminGetChildComments.all(id)
    for (const child of children) {
      deleteCommentTree(child.id)
    }

    stmtAdminDeleteModerationTokens.run(id)
    stmtAdminDeleteReplyTokens.run(id)
    return stmtAdminPermanentDelete.run(id)
  }

  const permanentlyDeleteComment = db.transaction(id => deleteCommentTree(id))

  function adminAction({ id, action }) {
    const now = Date.now()
    const comment = stmtAdminGetComment.get(id)
    if (!comment) return { ok: false, code: "COMMENT_NOT_FOUND", status: 404 }

    let result
    if (action === ACTIONS.APPROVE) result = stmtAdminApprove.run(now, now, id)
    else if (action === ACTIONS.REJECT) result = stmtAdminReject.run(now, now, id)
    else if (action === ACTIONS.DELETE) result = stmtAdminDelete.run(now, id)
    else if (action === ACTIONS.RESTORE) result = stmtAdminRestore.run(now, id)
    else if (action === ACTIONS.PERMANENT_DELETE) result = permanentlyDeleteComment(id)
    else return { ok: false, code: "INVALID_ACTION", status: 400 }

    if (result.changes !== 1) {
      return { ok: false, code: "ACTION_NOT_ALLOWED", status: 409 }
    }

    return { ok: true, comment }
  }

  function isPublicReplyTargetVisible(id, network) {
    const seen = new Set()
    let currentId = id

    while (currentId) {
      if (seen.has(currentId)) return false
      seen.add(currentId)

      const row = stmtGetPublicParent.get(currentId)
      if (!row) return false
      if (row.network !== network) return false
      if (row.status !== COMMENT_STATUSES.APPROVED) return false

      currentId = row.parent_id || null
    }

    return true
  }

  async function sendTelegramNotification(data) {
    const botToken =
      process.env.COMMENT_TG_TOKEN ||
      process.env.TELEGRAM_BOT_TOKEN ||
      process.env.TG_TOKEN

    const chatId =
      process.env.COMMENT_TG_CHAT_ID ||
      process.env.TELEGRAM_CHAT_ID ||
      process.env.TG_CHAT_ID

    if (!botToken || !chatId) {
      return { sent: false, skipped: true }
    }

    let timeout = null

    try {
      const title =
        data.itemType === "Reply"
          ? "New Pending Reply"
          : "New Pending Comment"

      const timestamp = new Date().toLocaleString("en-US", {
        timeZone: "Asia/Bangkok",
        hour12: false
      })

      const text =
`⚡ ZalalenA Faucet | ${title} | ${timestamp}

Network: ${data.networkLabel}
Type: ${data.itemType}
Name: ${data.displayName}
Email: ${data.email || "-"}
Status: Pending review

Message:
${data.message}`.trimEnd()

      const buttons = []
      if (data.approveUrl || data.rejectUrl) {
        const row = []
        if (data.approveUrl) row.push({ text: "Approve", url: data.approveUrl })
        if (data.rejectUrl) row.push({ text: "Reject", url: data.rejectUrl })
        buttons.push(row)
      }
      if (data.replyUrl) {
        buttons.push([{ text: "Reply", url: data.replyUrl }])
      }

      const controller = new AbortController()
      timeout = setTimeout(
        () => controller.abort(),
        Number(process.env.TG_TIMEOUT_MS || 10000)
      )

      await fetchFn(`https://api.telegram.org/bot${botToken}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text,
          disable_web_page_preview: true,
          ...(buttons.length
            ? { reply_markup: { inline_keyboard: buttons } }
            : {})
        }),
        signal: controller.signal
      })

      return { sent: true, skipped: false }
    } catch (err) {
      console.error("[COMMENT TELEGRAM ERROR]", err.message)
      return { sent: false, skipped: false, error: err.message }
    } finally {
      if (timeout) clearTimeout(timeout)
    }
  }

  async function sendReplyEmailToParent({
    commentId,
    network,
    replyMessage,
    pageUrl,
    replyDisplayName
  }) {
    const parent = stmtGetReplyParent.get(commentId)
    if (!parent || !parent.email) {
      return { sent: false, skipped: true }
    }

    const networkLabel = networks[network]?.name || network
    return sendCommentReplyEmail({
      to: parent.email,
      networkLabel,
      displayName: parent.display_name || replyDisplayName || "there",
      replyMessage,
      pageUrl,
      replyFromLabel: replyDisplayName || "ZalalenA Faucet"
    })
  }

  async function submitPendingComment(req, res, { parentId = null } = {}) {
    try {
      if (!validateRequest(req)) {
        return res.status(403).json({ success: false, code: "VERIFY_AGAIN" })
      }

      const resolved = resolveNetwork(req.params.network, networks)
      if (!resolved) {
        return res.status(404).json({ success: false, code: "NETWORK_DISABLED" })
      }
      const network = resolved.key

      if (parentId) {
        if (!isPublicReplyTargetVisible(parentId, network)) {
          return res.status(404).json({ success: false, code: "PARENT_COMMENT_NOT_FOUND" })
        }
      }

      if (isSubmitLimited(req.ip)) {
        return res.status(429).json({ success: false, code: "RATE_LIMITED" })
      }

      const displayName = normalizeText(req.body?.displayName, 80) || "Anonymous"
      const rawEmail = String(req.body?.email || "").trim()
      const email = normalizeEmail(rawEmail)
      const message = normalizeText(req.body?.message, 600)

      if (rawEmail && !email) {
        return res.status(400).json({ success: false, code: "INVALID_EMAIL" })
      }

      if (message.length < 3 || message.length > 600) {
        return res.status(400).json({ success: false, code: "INVALID_MESSAGE" })
      }

      const now = Date.now()
      const insert = stmtInsertComment.run(
        network,
        displayName,
        email || null,
        message,
        normalizeIP(req.ip),
        String(req.headers["user-agent"] || "").slice(0, 300),
        now,
        parentId || null
      )

      const commentId = Number(insert.lastInsertRowid)
      const tokenTtl = Number(process.env.COMMENT_MODERATION_TOKEN_TTL_MS || 7 * 24 * 60 * 60 * 1000)
      const expiresAt = now + tokenTtl
      const approveToken = crypto.randomBytes(32).toString("base64url")
      const rejectToken = crypto.randomBytes(32).toString("base64url")
      const replyToken = crypto.randomBytes(32).toString("base64url")

      stmtInsertModerationToken.run(commentId, ACTIONS.APPROVE, tokenHash(approveToken), expiresAt, now)
      stmtInsertModerationToken.run(commentId, ACTIONS.REJECT, tokenHash(rejectToken), expiresAt, now)
      stmtInsertReplyToken.run(commentId, tokenHash(replyToken), expiresAt, now)

      const networkLabel = resolved.config?.name || network
      const baseUrl = getBaseUrl(req)
      const approveUrl = `${baseUrl}/comments/moderate?action=approve&token=${encodeURIComponent(approveToken)}`
      const rejectUrl = `${baseUrl}/comments/moderate?action=reject&token=${encodeURIComponent(rejectToken)}`
      const replyUrl = `${baseUrl}/comments/reply?token=${encodeURIComponent(replyToken)}`
      const timestamp = new Date(now).toISOString()
      const itemType = notificationSubjectType(parentId)

      const mailResult = await sendCommentModerationEmail({
        networkLabel,
        displayName,
        email,
        message,
        timestamp,
        approveUrl,
        rejectUrl,
        replyUrl,
        itemType
      }).catch(err => {
        console.error("[COMMENT MAIL ERROR]", err.message)
        return { sent: false, skipped: false, error: err.message }
      })

      const telegramResult = await sendTelegramNotification({
        networkLabel,
        displayName,
        email,
        message,
        itemType,
        approveUrl,
        rejectUrl,
        replyUrl
      })

      return res.status(202).json({
        success: true,
        status: COMMENT_STATUSES.PENDING,
        message: `${itemType} submitted for moderation.`,
        notifications: {
          mail: !!mailResult.sent,
          telegram: !!telegramResult.sent
        }
      })
    } catch (err) {
      console.error("[COMMENTS SUBMIT ERROR]", err)
      return res.status(500).json({ success: false, code: "COMMENT_SUBMIT_FAILED" })
    }
  }

  router.get("/api/comments/:network", (req, res) => {
    try {
      const resolved = resolveNetwork(req.params.network, networks)
      if (!resolved) {
        return res.status(404).json({ success: false, code: "NETWORK_DISABLED" })
      }
      const network = resolved.key

      const limit = Math.min(Math.max(Number(req.query.limit || 20), 1), 50)
      const offset = Math.max(Number(req.query.offset || 0), 0)
      const tree = buildPublicTree(
        stmtListPublicApproved.all(network),
        limit,
        offset
      )

      return res.json({
        success: true,
        network: resolved.slug,
        count: tree.count,
        comments: tree.comments
      })
    } catch (err) {
      console.error("[COMMENTS LIST ERROR]", err)
      return res.status(500).json({ success: false, code: "COMMENTS_UNAVAILABLE" })
    }
  })

  router.post("/api/comments/:network", async (req, res) => {
    return submitPendingComment(req, res)
  })

  router.post("/api/comments/:network/:parentId/replies", async (req, res) => {
    const parentId = Number(req.params.parentId)

    if (!Number.isInteger(parentId) || parentId <= 0) {
      return res.status(400).json({ success: false, code: "INVALID_PARENT_COMMENT" })
    }

    return submitPendingComment(req, res, { parentId })
  })

  router.get("/comments/moderate", async (req, res) => {
    try {
      const action = normalizeText(req.query.action, 20)
      const token = String(req.query.token || "").trim()

      if (![ACTIONS.APPROVE, ACTIONS.REJECT].includes(action) || !token) {
        return res.status(400).type("html").send(
          htmlPage("Invalid moderation link", "This moderation link is missing required data.")
        )
      }

      const result = moderateComment({
        action,
        hash: tokenHash(token),
        now: Date.now()
      })

      if (!result.ok) {
        return res.status(400).type("html").send(
          htmlPage("Moderation link unavailable", "This link is invalid, expired, or has already been used.")
        )
      }

      if (action === ACTIONS.APPROVE && result.parentId) {
        await sendReplyEmailToParent({
          commentId: result.parentId,
          network: result.network,
          replyMessage: result.message,
          pageUrl: getBaseUrl(req),
          replyDisplayName: result.displayName
        }).catch(err => {
          console.error("[COMMENT USER REPLY MAIL ERROR]", err.message)
        })
      }

      const title =
        action === ACTIONS.APPROVE
          ? "Comment approved successfully."
          : "Comment rejected successfully."

      return res.type("html").send(
        htmlPage(title, "You can close this page.")
      )
    } catch (err) {
      console.error("[COMMENTS MODERATE ERROR]", err)
      return res.status(500).type("html").send(
        htmlPage("Moderation failed", "Please try again later.")
      )
    }
  })

  router.get("/comments/reply", (req, res) => {
    try {
      const token = String(req.query.token || "").trim()
      if (!token) {
        return res.status(400).type("html").send(
          htmlPage("Invalid reply link", "This reply link is missing required data.")
        )
      }

      const row = stmtGetReplyToken.get(tokenHash(token))
      if (!row || row.used_at || Number(row.expires_at || 0) <= Date.now()) {
        return res.status(400).type("html").send(
          htmlPage("Reply link unavailable", "This link is invalid, expired, or has already been used.")
        )
      }

      return res.type("html").send(replyPage(token, basePath))
    } catch (err) {
      console.error("[COMMENT REPLY PAGE ERROR]", err)
      return res.status(500).type("html").send(
        htmlPage("Reply unavailable", "Please try again later.")
      )
    }
  })

  router.post("/comments/reply", async (req, res) => {
    try {
      const token = String(req.body?.token || "").trim()
      const message = normalizeText(req.body?.message, 1000)

      if (!token || message.length < 3 || message.length > 1000) {
        return res.status(400).type("html").send(
          htmlPage("Invalid reply", "Please write a valid reply message.")
        )
      }

      const result = replyFromEmailToken({
        hash: tokenHash(token),
        message,
        ip: normalizeIP(req.ip),
        userAgent: String(req.headers["user-agent"] || "").slice(0, 300),
        now: Date.now()
      })

      if (!result.ok) {
        return res.status(400).type("html").send(
          htmlPage("Reply link unavailable", "This link is invalid, expired, or has already been used.")
        )
      }

      const networkLabel = networks[result.network]?.name || result.network
      await sendCommentReplyEmail({
        to: result.email,
        networkLabel,
        displayName: result.displayName,
        replyMessage: message,
        pageUrl: getBaseUrl(req),
        replyFromLabel: "ZalalenA Admin"
      }).catch(err => {
        console.error("[COMMENT REPLY MAIL ERROR]", err.message)
      })

      return res.type("html").send(
        htmlPage("Reply sent successfully.", "The original message is approved and your reply is now public.")
      )
    } catch (err) {
      console.error("[COMMENT REPLY SUBMIT ERROR]", err)
      return res.status(500).type("html").send(
        htmlPage("Reply failed", "Please try again later.")
      )
    }
  })

  router.get("/admin/comments", requireAdmin, (req, res) => {
    return res.type("html").send(adminPage(asset, basePath))
  })

  router.get("/admin/api/comments/networks", requireAdmin, (req, res) => {
    return res.json({
      success: true,
      networks: Object.keys(networks).map(key => ({
        slug: networks[key]?.slug || key,
        key,
        name: networks[key]?.name || key
      }))
    })
  })

  router.get("/admin/api/comments", requireAdmin, (req, res) => {
    try {
      const resolved = req.query.network
        ? resolveNetwork(req.query.network, networks)
        : null
      const network = resolved?.key || ""
      const status = normalizeText(req.query.status, 20)
      const search = normalizeSearch(req.query.search)
      const page = Math.max(Number(req.query.page || 1), 1)
      const limit = Math.min(Math.max(Number(req.query.limit || 20), 1), 100)

      if (req.query.network && !resolved) {
        return res.status(400).json({ success: false, code: "INVALID_NETWORK" })
      }

      if (status && !validStatus.has(status)) {
        return res.status(400).json({ success: false, code: "INVALID_STATUS" })
      }

      const result = adminListQuery({
        network,
        status,
        search,
        limit,
        offset: (page - 1) * limit
      })

      return res.json({
        success: true,
        page,
        limit,
        total: result.total,
        comments: result.rows.map(row => toAdminComment(row, networks))
      })
    } catch (err) {
      console.error("[ADMIN COMMENTS LIST ERROR]", err)
      return res.status(500).json({ success: false, code: "ADMIN_COMMENTS_UNAVAILABLE" })
    }
  })

  router.post("/admin/api/comments/:id/reply", requireAdmin, async (req, res) => {
    try {
      const id = Number(req.params.id)
      const message = normalizeText(req.body?.message, 1000)

      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ success: false, code: "INVALID_COMMENT" })
      }

      if (message.length < 3 || message.length > 1000) {
        return res.status(400).json({ success: false, code: "INVALID_MESSAGE" })
      }

      const target = stmtGetAdminReplyTarget.get(id)
      if (!target) {
        return res.status(404).json({ success: false, code: "COMMENT_NOT_FOUND" })
      }

      if (target.status === COMMENT_STATUSES.DELETED) {
        return res.status(409).json({ success: false, code: "ACTION_NOT_ALLOWED" })
      }

      const now = Date.now()
      const displayName =
        normalizeText(process.env.ADMIN_COMMENTS_DISPLAY_NAME, 80) ||
        "ZalalenA Admin"

      stmtInsertAdminReply.run(
        target.network,
        displayName,
        message,
        normalizeIP(req.ip),
        String(req.headers["user-agent"] || "").slice(0, 300),
        now,
        id,
        now
      )

      const networkLabel = networks[target.network]?.name || target.network
      const pageUrl = getBaseUrl(req)
      const mailResult = await sendCommentReplyEmail({
        to: target.email,
        networkLabel,
        displayName: target.display_name,
        replyMessage: message,
        pageUrl,
        replyFromLabel: displayName
      }).catch(err => {
        console.error("[COMMENT REPLY MAIL ERROR]", err.message)
        return { sent: false, skipped: false, error: err.message }
      })

      return res.status(201).json({
        success: true,
        notifications: {
          mail: !!mailResult.sent
        }
      })
    } catch (err) {
      console.error("[ADMIN COMMENT REPLY ERROR]", err)
      return res.status(500).json({ success: false, code: "ADMIN_REPLY_FAILED" })
    }
  })

  router.post("/admin/api/comments/:id/action", requireAdmin, async (req, res) => {
    try {
      const id = Number(req.params.id)
      const action = normalizeText(req.body?.action, 20)

      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ success: false, code: "INVALID_COMMENT" })
      }

      if (!validActions.has(action)) {
        return res.status(400).json({ success: false, code: "INVALID_ACTION" })
      }

      const result = adminAction({ id, action })
      if (!result.ok) {
        return res.status(result.status).json({ success: false, code: result.code })
      }

      if (
        action === ACTIONS.APPROVE &&
        result.comment?.parent_id &&
        result.comment.status === COMMENT_STATUSES.PENDING
      ) {
        await sendReplyEmailToParent({
          commentId: result.comment.parent_id,
          network: result.comment.network,
          replyMessage: result.comment.message,
          pageUrl: getBaseUrl(req),
          replyDisplayName: result.comment.display_name
        }).catch(err => {
          console.error("[ADMIN COMMENT USER REPLY MAIL ERROR]", err.message)
        })
      }

      return res.json({ success: true })
    } catch (err) {
      console.error("[ADMIN COMMENTS ACTION ERROR]", err)
      return res.status(500).json({ success: false, code: "ADMIN_ACTION_FAILED" })
    }
  })

  return router
}

module.exports = {
  createCommentsRoutes
}
