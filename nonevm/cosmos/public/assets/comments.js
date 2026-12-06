(function () {
  const root = document.querySelector("[data-comments-network]")
  if (!root) return

  const network = root.getAttribute("data-comments-network")
  const trigger = root.querySelector(".comments-trigger")
  const countNode = root.querySelector(".comments-count")
  const panel = root.querySelector(".comments-panel")
  const closeButton = root.querySelector(".comments-close")
  const list = root.querySelector(".comments-list")
  const composeToggle = root.querySelector(".comments-compose-toggle")
  const form = root.querySelector(".comments-form")
  const sendButton = root.querySelector(".comments-send")
  const formStatus = root.querySelector(".comments-form-status")

  if (
    !network ||
    !trigger ||
    !countNode ||
    !panel ||
    !closeButton ||
    !list ||
    !composeToggle ||
    !form ||
    !sendButton ||
    !formStatus
  ) {
    return
  }

  let commentsLoaded = false
  let commentsCache = []

  function setupTriggerIcon() {
    const iconSlot = trigger.querySelector(".comments-icon-slot")
    if (!iconSlot) return
    if (iconSlot.querySelector(".comments-icon")) return

    iconSlot.textContent = ""

    const icon = document.createElement("img")
    icon.className = "comments-icon"
    icon.src = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E"
    icon.alt = ""
    icon.decoding = "async"
    icon.loading = "lazy"

    iconSlot.appendChild(icon)
  }

  function apiUrl() {
    return `/api/comments/${encodeURIComponent(network)}`
  }

  function replyApiUrl(parentId) {
    return `${apiUrl()}/${encodeURIComponent(parentId)}/replies`
  }

  function setStatus(message, type) {
    formStatus.textContent = message || ""
    formStatus.classList.toggle("is-success", type === "success")
    formStatus.classList.toggle("is-error", type === "error")
  }

  function formatTime(value) {
    const date = new Date(value)
    if (Number.isNaN(date.getTime())) return ""

    const diff = Date.now() - date.getTime()
    const minute = 60 * 1000
    const hour = 60 * minute
    const day = 24 * hour

    if (diff < minute) return "just now"
    if (diff < hour) return `${Math.floor(diff / minute)} minutes ago`
    if (diff < day) return `${Math.floor(diff / hour)} hours ago`
    if (diff < day * 2) return "yesterday"

    return date.toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      year: date.getFullYear() === new Date().getFullYear() ? undefined : "numeric"
    })
  }

  function initials(name) {
    return String(name || "A")
      .trim()
      .slice(0, 2)
      .toUpperCase() || "A"
  }

  function serializeForm(targetForm) {
    const formData = new FormData(targetForm)
    return {
      displayName: String(formData.get("displayName") || ""),
      email: String(formData.get("email") || ""),
      message: String(formData.get("message") || "")
    }
  }

  function createDropdownArrow(className) {
    const icon = document.createElement("span")
    icon.className = className
    icon.setAttribute("aria-hidden", "true")
    icon.textContent = "▾"

    return icon
  }

  function setupComposeToggle() {
    composeToggle.textContent = ""

    const label = document.createElement("span")
    label.textContent = "Leave a message"

    composeToggle.append(label, createDropdownArrow("comments-compose-arrow"))
    composeToggle.setAttribute("aria-expanded", "false")
  }

  function setButtonLoading(button, loading) {
    button.disabled = loading
    button.innerHTML = loading
      ? '<span class="comments-button-spinner" aria-hidden="true"></span><span>Sending</span>'
      : "<span>Send</span>"
  }

  function buildMiniForm({ parentId }) {
    const replyForm = document.createElement("form")
    replyForm.className = "comment-reply-form"
    replyForm.hidden = true

    const name = document.createElement("input")
    name.name = "displayName"
    name.maxLength = 80
    name.autocomplete = "name"
    name.placeholder = "Name"

    const email = document.createElement("input")
    email.name = "email"
    email.type = "email"
    email.maxLength = 254
    email.autocomplete = "email"
    email.placeholder = "Email optional"

    const message = document.createElement("textarea")
    message.name = "message"
    message.minLength = 3
    message.maxLength = 600
    message.required = true
    message.placeholder = "Write a short reply"

    const actions = document.createElement("div")
    actions.className = "comment-reply-actions"

    const send = document.createElement("button")
    send.type = "submit"
    setButtonLoading(send, false)

    const status = document.createElement("p")
    status.className = "comment-reply-status"

    actions.appendChild(send)
    replyForm.append(name, email, message, actions, status)

    replyForm.addEventListener("submit", async event => {
      event.preventDefault()

      const payload = serializeForm(replyForm)
      if (payload.message.trim().length < 3) {
        status.textContent = "Please write a little more."
        status.className = "comment-reply-status is-error"
        return
      }

      setButtonLoading(send, true)
      status.textContent = ""
      status.className = "comment-reply-status"

      try {
        const response = await fetch(replyApiUrl(parentId), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Accept": "application/json"
          },
          body: JSON.stringify(payload)
        })
        const data = await response.json()

        if (!response.ok || !data.success) {
          throw new Error(data.code || "COMMENT_SUBMIT_FAILED")
        }

        replyForm.reset()
        status.textContent = "Thanks. Your reply is pending review."
        status.className = "comment-reply-status is-success"
        commentsLoaded = false
      } catch (err) {
        const code = String(err.message || "")
        status.textContent = code === "RATE_LIMITED" ? "Please wait before sending another reply." : "Could not send right now."
        status.className = "comment-reply-status is-error"
      } finally {
        setButtonLoading(send, false)
      }
    })

    return replyForm
  }

  function renderComments(comments) {
    list.textContent = ""

    if (!comments.length) {
      const empty = document.createElement("p")
      empty.className = "comments-empty"
      empty.textContent = "No approved messages yet."
      list.appendChild(empty)
      return
    }

    function countReplies(items) {
      return items.reduce((total, item) => {
        const nested = Array.isArray(item.replies) ? item.replies : []
        return total + 1 + countReplies(nested)
      }, 0)
    }

    function createItem(comment) {
      const item = document.createElement("article")
      item.className = "comment-item"

      const avatar = document.createElement("div")
      avatar.className = "comment-avatar"
      avatar.textContent = initials(comment.displayName || "Anonymous")

      const body = document.createElement("div")
      body.className = "comment-body"

      const name = document.createElement("p")
      name.className = "comment-name"
      name.textContent = comment.displayName || "Anonymous"

      const message = document.createElement("p")
      message.className = "comment-message"
      message.textContent = comment.message || ""

      const time = document.createElement("p")
      time.className = "comment-time"
      time.textContent = formatTime(comment.createdAt)

      const actions = document.createElement("div")
      actions.className = "comment-actions"

      body.append(name, message, time, actions)

      const replyToggle = document.createElement("button")
      replyToggle.type = "button"
      replyToggle.className = "comment-reply-toggle"
      replyToggle.textContent = "Reply"

      const replyForm = buildMiniForm({
        parentId: comment.id
      })

      replyToggle.addEventListener("click", () => {
        replyForm.hidden = !replyForm.hidden
        if (!replyForm.hidden) {
          replyForm.querySelector("[name='displayName']").focus()
        }
      })

      actions.appendChild(replyToggle)
      body.appendChild(replyForm)

      if (Array.isArray(comment.replies) && comment.replies.length) {
        const replyCount = countReplies(comment.replies)
        const repliesToggle = document.createElement("button")
        repliesToggle.type = "button"
        repliesToggle.className = "comment-replies-toggle"
        repliesToggle.setAttribute("aria-expanded", "false")

        const repliesLabel = document.createElement("span")
        repliesLabel.textContent = `${replyCount} ${replyCount === 1 ? "reply" : "replies"}`

        repliesToggle.append(repliesLabel, createDropdownArrow("comment-replies-arrow"))

        const replies = document.createElement("div")
        replies.className = "comment-replies"
        replies.hidden = true
        comment.replies.forEach(reply => replies.appendChild(createItem(reply)))

        repliesToggle.addEventListener("click", () => {
          const isOpen = repliesToggle.getAttribute("aria-expanded") === "true"
          replies.hidden = isOpen
          repliesToggle.setAttribute("aria-expanded", String(!isOpen))
        })

        actions.appendChild(repliesToggle)
        body.appendChild(replies)
      }

      item.append(avatar, body)
      return item
    }

    comments.forEach(comment => {
      list.appendChild(createItem(comment))
    })
  }

  async function loadComments(force) {
    if (commentsLoaded && !force) {
      renderComments(commentsCache)
      return
    }

    list.textContent = ""
    const loading = document.createElement("p")
    loading.className = "comments-loading"
    loading.textContent = "Loading..."
    list.appendChild(loading)

    try {
      const response = await fetch(`${apiUrl()}?limit=20`, {
        headers: { "Accept": "application/json" }
      })
      const data = await response.json()

      if (!response.ok || !data.success) {
        throw new Error(data.code || "COMMENTS_UNAVAILABLE")
      }

      commentsCache = Array.isArray(data.comments) ? data.comments : []
      commentsLoaded = true
      countNode.textContent = String(Number(data.count || 0))
      renderComments(commentsCache)
    } catch (_) {
      list.textContent = ""
      const error = document.createElement("p")
      error.className = "comments-error"
      error.textContent = "Comments are unavailable right now."
      list.appendChild(error)
    }
  }

  async function loadCount() {
    try {
      const response = await fetch(`${apiUrl()}?limit=1`, {
        headers: { "Accept": "application/json" }
      })
      const data = await response.json()
      if (response.ok && data.success) {
        countNode.textContent = String(Number(data.count || 0))
      }
    } catch (_) {}
  }

  function openPanel() {
    panel.hidden = false
    trigger.setAttribute("aria-expanded", "true")
    loadComments(false)
  }

  function closePanel() {
    panel.hidden = true
    trigger.setAttribute("aria-expanded", "false")
  }

  trigger.addEventListener("click", () => {
    if (panel.hidden) openPanel()
    else closePanel()
  })

  closeButton.addEventListener("click", closePanel)

  composeToggle.addEventListener("click", () => {
    form.hidden = !form.hidden
    composeToggle.setAttribute("aria-expanded", String(!form.hidden))
    if (!form.hidden) {
      form.querySelector("[name='displayName']").focus()
    }
  })

  form.addEventListener("submit", async event => {
    event.preventDefault()
    setStatus("", "")

    const payload = serializeForm(form)

    if (payload.message.trim().length < 3) {
      setStatus("Please write a little more.", "error")
      return
    }

    setButtonLoading(sendButton, true)

    try {
      const response = await fetch(apiUrl(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify(payload)
      })
      const data = await response.json()

      if (!response.ok || !data.success) {
        throw new Error(data.code || "COMMENT_SUBMIT_FAILED")
      }

      form.reset()
      setStatus("Thanks. Your message is pending review.", "success")
      commentsLoaded = false
      await loadComments(true)
    } catch (err) {
      const code = String(err.message || "")
      setStatus(code === "RATE_LIMITED" ? "Please wait before sending another message." : "Could not send right now.", "error")
    } finally {
      setButtonLoading(sendButton, false)
    }
  })

  setupTriggerIcon()
  setupComposeToggle()
  loadCount()
})()
