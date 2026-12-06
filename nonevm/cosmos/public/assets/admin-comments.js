(function () {
  const basePath = String(window.__BASE_PATH || "").replace(/\/+$/, "")
  const appPath = path => `${basePath}${path}`
  const networkSelect = document.getElementById("adminNetwork")
  const statusSelect = document.getElementById("adminStatus")
  const searchInput = document.getElementById("adminSearch")
  const list = document.getElementById("adminCommentsList")
  const prev = document.getElementById("adminPrev")
  const next = document.getElementById("adminNext")
  const pageInfo = document.getElementById("adminPageInfo")
  const tabs = Array.from(document.querySelectorAll(".status-tabs button"))
  const dialog = document.getElementById("confirmDialog")
  const confirmText = document.getElementById("confirmText")

  if (!networkSelect || !statusSelect || !searchInput || !list || !prev || !next || !pageInfo) {
    return
  }

  const state = {
    page: 1,
    limit: 20,
    total: 0,
    loading: false
  }

  function initials(name) {
    return String(name || "A")
      .trim()
      .slice(0, 2)
      .toUpperCase() || "A"
  }

  function formatTime(value) {
    const date = new Date(value)
    if (Number.isNaN(date.getTime())) return ""
    return date.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    })
  }

  function buildQuery() {
    const params = new URLSearchParams()
    params.set("page", String(state.page))
    params.set("limit", String(state.limit))

    if (networkSelect.value) params.set("network", networkSelect.value)
    if (statusSelect.value) params.set("status", statusSelect.value)
    if (searchInput.value.trim()) params.set("search", searchInput.value.trim())

    return params.toString()
  }

  function actionButton(label, action, id, className) {
    const button = document.createElement("button")
    button.type = "button"
    button.textContent = label
    button.className = className || ""
    button.addEventListener("click", () => runAction(id, action))
    return button
  }

  function renderActions(comment) {
    const wrap = document.createElement("div")
    wrap.className = "comment-actions"

    if (comment.status !== "deleted" && comment.status !== "rejected") {
      const reply = document.createElement("button")
      reply.type = "button"
      reply.textContent = "Reply"
      reply.className = "reply"
      reply.addEventListener("click", () => replyToComment(comment.id))
      wrap.appendChild(reply)
    }

    if (comment.status === "pending") {
      wrap.append(
        actionButton("Approve", "approve", comment.id, "approve"),
        actionButton("Reject", "reject", comment.id, "reject")
      )
    }

    if (comment.status === "approved") {
      wrap.append(actionButton("Delete", "delete", comment.id, "reject"))
    }

    if (comment.status === "deleted") {
      wrap.append(actionButton("Restore", "restore", comment.id, "restore"))
    }

    if (comment.status === "deleted" || comment.status === "rejected") {
      wrap.append(actionButton("Delete permanently", "permanent_delete", comment.id, "danger"))
    }

    return wrap
  }

  function render(comments) {
    list.textContent = ""

    if (!comments.length) {
      const empty = document.createElement("p")
      empty.className = "empty"
      empty.textContent = "No comments found."
      list.appendChild(empty)
      return
    }

    comments.forEach(comment => {
      const item = document.createElement("article")
      item.className = `admin-comment${comment.isReply ? " is-reply" : ""}`

      const avatar = document.createElement("div")
      avatar.className = "avatar"
      avatar.textContent = initials(comment.displayName)

      const main = document.createElement("div")
      main.className = "comment-main"

      const title = document.createElement("div")
      title.className = "comment-title"

      const name = document.createElement("strong")
      name.textContent = comment.displayName || "Anonymous"

      const badge = document.createElement("span")
      badge.className = `badge ${comment.status}`
      badge.textContent = comment.status

      title.append(name, badge)

      const meta = document.createElement("p")
      meta.className = "meta"
      meta.textContent = `${comment.networkLabel} · ${formatTime(comment.createdAt)}${comment.isReply ? " · Reply" : ""}`

      const message = document.createElement("p")
      message.className = "message"
      message.textContent = comment.message || ""

      main.append(title, meta, message)
      item.append(avatar, main, renderActions(comment))
      list.appendChild(item)
    })
  }

  async function loadNetworks() {
    try {
      const response = await fetch(appPath("/admin/api/comments/networks"))
      const data = await response.json()
      if (!response.ok || !data.success) return

      data.networks.forEach(network => {
        const option = document.createElement("option")
        option.value = network.slug
        option.textContent = network.name
        networkSelect.appendChild(option)
      })
    } catch (_) {}
  }

  async function loadComments() {
    if (state.loading) return
    state.loading = true
    list.innerHTML = '<p class="empty">Loading...</p>'

    try {
      const response = await fetch(appPath(`/admin/api/comments?${buildQuery()}`))
      const data = await response.json()
      if (!response.ok || !data.success) throw new Error(data.code || "LOAD_FAILED")

      state.total = Number(data.total || 0)
      render(Array.isArray(data.comments) ? data.comments : [])

      const maxPage = Math.max(Math.ceil(state.total / state.limit), 1)
      pageInfo.textContent = `Page ${state.page} of ${maxPage}`
      prev.disabled = state.page <= 1
      next.disabled = state.page >= maxPage
    } catch (_) {
      list.innerHTML = '<p class="empty">Could not load comments.</p>'
    } finally {
      state.loading = false
    }
  }

  function confirmDelete(message) {
    if (!dialog || !confirmText || typeof dialog.showModal !== "function") {
      return Promise.resolve(window.confirm(message))
    }

    confirmText.textContent = message
    dialog.showModal()

    return new Promise(resolve => {
      dialog.addEventListener("close", () => {
        resolve(dialog.returnValue === "confirm")
      }, { once: true })
    })
  }

  async function runAction(id, action) {
    if (action === "delete" && !(await confirmDelete("Delete this comment?"))) {
      return
    }

    if (action === "permanent_delete" && !(await confirmDelete("Permanently delete this comment and its replies?"))) {
      return
    }

    try {
      const response = await fetch(appPath(`/admin/api/comments/${id}/action`), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify({ action })
      })
      const data = await response.json()
      if (!response.ok || !data.success) throw new Error(data.code || "ACTION_FAILED")
      await loadComments()
    } catch (_) {
      window.alert("Action failed.")
    }
  }

  async function replyToComment(id) {
    const message = window.prompt("Reply to this comment")
    if (!message || message.trim().length < 3) {
      return
    }

    try {
      const response = await fetch(appPath(`/admin/api/comments/${id}/reply`), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify({ message })
      })
      const data = await response.json()
      if (!response.ok || !data.success) throw new Error(data.code || "REPLY_FAILED")
      await loadComments()
    } catch (_) {
      window.alert("Reply failed.")
    }
  }

  function resetAndLoad() {
    state.page = 1
    loadComments()
  }

  let searchTimer = null
  searchInput.addEventListener("input", () => {
    clearTimeout(searchTimer)
    searchTimer = setTimeout(resetAndLoad, 250)
  })

  networkSelect.addEventListener("change", resetAndLoad)
  statusSelect.addEventListener("change", () => {
    tabs.forEach(tab => tab.classList.toggle("active", tab.dataset.status === statusSelect.value))
    resetAndLoad()
  })

  tabs.forEach(tab => {
    tab.addEventListener("click", () => {
      statusSelect.value = tab.dataset.status || ""
      tabs.forEach(item => item.classList.toggle("active", item === tab))
      resetAndLoad()
    })
  })

  prev.addEventListener("click", () => {
    state.page = Math.max(state.page - 1, 1)
    loadComments()
  })

  next.addEventListener("click", () => {
    state.page += 1
    loadComments()
  })

  loadNetworks()
  loadComments()
})()
