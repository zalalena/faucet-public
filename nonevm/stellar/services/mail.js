const net = require("net")
const tls = require("tls")

function smtpReady() {
  return !!(
    process.env.SMTP_HOST &&
    process.env.SMTP_PORT &&
    process.env.SMTP_USER &&
    process.env.SMTP_PASS
  )
}

function escapeHeader(value = "") {
  return String(value || "")
    .replace(/[\r\n]+/g, " ")
    .trim()
}

function parseMailbox(value = "") {
  const raw = escapeHeader(value)
  const match = raw.match(/<([^<>@\s]+@[^<>\s]+)>/)
  const address = match ? match[1] : raw

  return {
    header: raw,
    address: address.trim()
  }
}

function escapeHtml(value = "") {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function emailButton(label, url, background, color) {
  return `<table role="presentation" cellpadding="0" cellspacing="0" style="display:inline-table;margin:0 8px 8px 0;border-collapse:separate"><tr><td bgcolor="${background}" style="border-radius:8px;background:${background};padding:10px 14px"><a href="${escapeHtml(url)}" style="display:inline-block;color:${color};font-family:Poppins,Arial,sans-serif;font-size:14px;font-weight:700;line-height:1;text-decoration:none"><font color="${color}">${escapeHtml(label)}</font></a></td></tr></table>`
}

function foldBody(value = "") {
  return String(value || "").replace(/\r?\n/g, "\r\n")
}

function encodeBase64(value = "") {
  return Buffer.from(String(value), "utf8").toString("base64")
}

function readLine(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buffer = ""
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error("SMTP_TIMEOUT"))
    }, timeoutMs)

    function cleanup() {
      clearTimeout(timer)
      socket.off("data", onData)
      socket.off("error", onError)
    }

    function onError(err) {
      cleanup()
      reject(err)
    }

    function onData(chunk) {
      buffer += chunk.toString("utf8")
      const lines = buffer.split(/\r?\n/).filter(Boolean)
      const last = lines[lines.length - 1] || ""

      if (/^\d{3}\s/.test(last)) {
        cleanup()
        resolve(buffer)
      }
    }

    socket.on("data", onData)
    socket.on("error", onError)
  })
}

async function expect(socket, expected, timeoutMs) {
  const response = await readLine(socket, timeoutMs)
  const code = Number(response.slice(0, 3))
  const accepted = Array.isArray(expected)
    ? expected.includes(code)
    : code === expected

  if (!accepted) {
    throw new Error(`SMTP_UNEXPECTED_${code}`)
  }

  return response
}

async function writeCommand(socket, command, expected, timeoutMs) {
  socket.write(`${command}\r\n`)
  return expect(socket, expected, timeoutMs)
}

function connectSmtp({ host, port, secure, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port })

    const timer = setTimeout(() => {
      socket.destroy()
      reject(new Error("SMTP_CONNECT_TIMEOUT"))
    }, timeoutMs)

    const readyEvent = secure ? "secureConnect" : "connect"

    socket.once(readyEvent, () => {
      clearTimeout(timer)
      resolve(socket)
    })

    socket.once("error", err => {
      clearTimeout(timer)
      reject(err)
    })
  })
}

function upgradeStartTls(socket, host, timeoutMs) {
  return new Promise((resolve, reject) => {
    const secureSocket = tls.connect({ socket, servername: host })
    const timer = setTimeout(() => {
      secureSocket.destroy()
      reject(new Error("SMTP_STARTTLS_TIMEOUT"))
    }, timeoutMs)

    secureSocket.once("secureConnect", () => {
      clearTimeout(timer)
      resolve(secureSocket)
    })

    secureSocket.once("error", err => {
      clearTimeout(timer)
      reject(err)
    })
  })
}

async function sendSmtpMail({
  to,
  from,
  subject,
  text,
  html,
  replyTo
}) {
  if (!smtpReady()) {
    console.warn("[MAIL SKIPPED] SMTP is not configured")
    return { sent: false, skipped: true }
  }

  const host = String(process.env.SMTP_HOST)
  const port = Number(process.env.SMTP_PORT)
  const secure = String(process.env.SMTP_SECURE || "").toLowerCase() === "true"
  const timeoutMs = Number(process.env.SMTP_TIMEOUT_MS || 10000)
  const fromMailbox = parseMailbox(from)
  const toMailbox = parseMailbox(to)
  const replyToMailbox = replyTo ? parseMailbox(replyTo) : null
  let socket = null

  try {
    socket = await connectSmtp({ host, port, secure, timeoutMs })
    await expect(socket, 220, timeoutMs)
    await writeCommand(socket, `EHLO ${host}`, 250, timeoutMs)

    if (!secure && String(process.env.SMTP_STARTTLS || "").toLowerCase() === "true") {
      await writeCommand(socket, "STARTTLS", 220, timeoutMs)
      socket = await upgradeStartTls(socket, host, timeoutMs)
      await writeCommand(socket, `EHLO ${host}`, 250, timeoutMs)
    }

    await writeCommand(socket, "AUTH LOGIN", 334, timeoutMs)
    await writeCommand(socket, encodeBase64(process.env.SMTP_USER), 334, timeoutMs)
    await writeCommand(socket, encodeBase64(process.env.SMTP_PASS), 235, timeoutMs)
    await writeCommand(socket, `MAIL FROM:<${fromMailbox.address}>`, 250, timeoutMs)
    await writeCommand(socket, `RCPT TO:<${toMailbox.address}>`, [250, 251], timeoutMs)
    await writeCommand(socket, "DATA", 354, timeoutMs)

    const headers = [
      `From: ${fromMailbox.header}`,
      `To: ${toMailbox.header}`,
      `Subject: ${escapeHeader(subject)}`,
      "MIME-Version: 1.0",
      html ? "Content-Type: text/html; charset=UTF-8" : "Content-Type: text/plain; charset=UTF-8"
    ]

    if (replyToMailbox) {
      headers.push(`Reply-To: ${replyToMailbox.header}`)
    }

    socket.write(`${headers.join("\r\n")}\r\n\r\n${foldBody(html || text || "")}\r\n.\r\n`)
    await expect(socket, 250, timeoutMs)
    await writeCommand(socket, "QUIT", 221, timeoutMs)

    return { sent: true, skipped: false }
  } finally {
    if (socket) {
      socket.end()
    }
  }
}

async function sendCommentModerationEmail({
  networkLabel,
  displayName,
  email,
  message,
  timestamp,
  approveUrl,
  rejectUrl,
  replyUrl,
  itemType = "Comment"
}) {
  const from = process.env.MAIL_FROM || "Faucet <no-reply@example.invalid>"
  const to = process.env.MAIL_TO || ""
  const subject = `[${networkLabel}] New ${itemType} Pending Approval`
  const userEmail = email || "Not provided"
const html =
`<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#fff;color:#111;font-family:Poppins,Arial,sans-serif">
  <div style="max-width:640px;margin:0 auto;padding:28px 18px">
    <div style="padding:20px 0;border-top:3px solid #facc15">
      <div style="color:#111;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;margin-bottom:8px">ZalalenA Faucet</div>
      <div style="color:#111;font-size:20px;font-weight:700;margin-bottom:18px">New ${escapeHtml(itemType)} Pending Approval</div>
      <table cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;color:#111;font-size:14px;line-height:1.7">
        <tr><td style="padding:5px 0;color:#777;width:120px">Network</td><td style="padding:5px 0;color:#111">${escapeHtml(networkLabel)}</td></tr>
        <tr><td style="padding:5px 0;color:#777">Name</td><td style="padding:5px 0;color:#111">${escapeHtml(displayName)}</td></tr>
        <tr><td style="padding:5px 0;color:#777">Email</td><td style="padding:5px 0;color:#111">${escapeHtml(userEmail)}</td></tr>
        <tr><td style="padding:5px 0;color:#777;vertical-align:top">Message</td><td style="padding:10px 12px;color:#111;white-space:pre-wrap;background:#fafafa;border:1px solid #ededed;border-radius:8px">${escapeHtml(message)}</td></tr>
        <tr><td style="padding:5px 0;color:#777">Timestamp</td><td style="padding:5px 0;color:#111">${escapeHtml(timestamp)}</td></tr>
      </table>
      <div style="margin-top:20px">
        ${emailButton("Approve", approveUrl, "#22c55e", "#08110a")}
        ${emailButton("Reject", rejectUrl, "#ef4444", "#170606")}
        ${emailButton("Reply", replyUrl, "#facc15", "#050505")}
      </div>
      <div style="margin-top:14px;color:#777;font-size:12px;line-height:1.6">Reply will approve the original message automatically and publish your admin response.</div>
    </div>
  </div>
</body>
</html>`
  const text =
`ZalalenA Faucet received a new ${String(itemType).toLowerCase()} pending review.

Network:
${networkLabel}

Name:
${displayName}

Email:
${userEmail}

Message:
${message}

Timestamp:
${timestamp}

APPROVE:
${approveUrl}

REJECT:
${rejectUrl}

REPLY:
${replyUrl}

Reply will approve the original message automatically and publish your admin response.`

  return sendSmtpMail({
    from,
    to,
    subject,
    text,
    html,
    replyTo: email || ""
  })
}

async function sendCommentReplyEmail({
  to,
  networkLabel,
  displayName,
  replyMessage,
  pageUrl,
  replyFromLabel = "ZalalenA Faucet"
}) {
  if (!to) {
    return { sent: false, skipped: true }
  }

  const from = process.env.MAIL_FROM || "Faucet <no-reply@example.invalid>"
  const subject = `[${networkLabel}] New reply on ZalalenA Faucet`
  const senderLabel = replyFromLabel || "ZalalenA Faucet"
  const text =
`Hi ${displayName || "there"},

${senderLabel} replied to your message.

Network:
${networkLabel}

Reply:
${replyMessage}

View it here:
${pageUrl}

Thanks for being part of the ZalalenA Faucet community.`
const html =
`<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#fff;color:#111;font-family:Poppins,Arial,sans-serif">
  <div style="max-width:640px;margin:0 auto;padding:28px 18px">
    <div style="padding:20px 0;border-top:3px solid #facc15">
      <div style="color:#111;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;margin-bottom:8px">ZalalenA Faucet</div>
      <div style="color:#111;font-size:20px;font-weight:700;margin-bottom:12px">Your message has a reply</div>
      <div style="color:#777;font-size:13px;margin-bottom:18px">${escapeHtml(networkLabel)}</div>
      <div style="padding:14px 16px;border-radius:10px;background:#fafafa;border:1px solid #ededed">
        <div style="color:#777;font-size:12px;text-transform:uppercase;letter-spacing:.03em;margin-bottom:8px">${escapeHtml(senderLabel)}</div>
        <div style="color:#111;white-space:pre-wrap;line-height:1.7;font-size:14px">${escapeHtml(replyMessage)}</div>
      </div>
      <div style="margin-top:18px">${emailButton("View in ZalalenA Faucet", pageUrl, "#facc15", "#050505")}</div>
      <div style="margin-top:14px;color:#777;font-size:12px;line-height:1.6">Thanks for being part of the ZalalenA Faucet community.</div>
    </div>
  </div>
</body>
</html>`

  return sendSmtpMail({
    from,
    to,
    subject,
    text,
    html
  })
}

module.exports = {
  sendSmtpMail,
  sendCommentModerationEmail,
  sendCommentReplyEmail
}
