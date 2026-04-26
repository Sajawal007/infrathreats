import { Controller } from "@hotwired/stimulus"

// Handles per-item and copy-all clipboard actions with a toast notification.
export default class extends Controller {
  static targets = ["container"]

  copyItem(event) {
    const text = event.currentTarget.dataset.clipboardTextValue
    this.#writeToClipboard(text)
  }

  copyAll(event) {
    const text = event.currentTarget.dataset.clipboardTextValue
    this.#writeToClipboard(text)
  }

  // ── Private ───────────────────────────────────────────────────────────────

  #writeToClipboard(text) {
    if (!text) return

    navigator.clipboard.writeText(text).then(() => {
      this.#toast("Copied!", "alert-success")
    }).catch(() => {
      // Fallback for older browsers
      const el = document.createElement("textarea")
      el.value = text
      el.style.position = "fixed"
      el.style.opacity = "0"
      document.body.appendChild(el)
      el.select()
      document.execCommand("copy")
      document.body.removeChild(el)
      this.#toast("Copied!", "alert-success")
    })
  }

  #toast(message, type = "alert-info") {
    const container = document.getElementById("toast-container")
    if (!container) return

    const toast = document.createElement("div")
    toast.className = `alert ${type} shadow-lg py-2 px-4 text-sm pointer-events-auto`
    toast.innerHTML = `<span>${message}</span>`
    container.appendChild(toast)

    setTimeout(() => toast.remove(), 2000)
  }
}
