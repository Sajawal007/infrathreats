import { Controller } from "@hotwired/stimulus"

// Turns a hidden textarea into a tag-input UI.
// Press Enter (or comma) in the text input to add a tag.
// Click × on a tag to remove it.
//
// Usage:
//   data-controller="tags"
//   data-tags-color-value="badge-info"  (optional daisyUI badge class)
//
//   Targets:
//     input  — the visible text input the user types into
//     hidden — the hidden textarea that stores newline-separated values
//     list   — the container where tags are rendered
export default class extends Controller {
  static targets = ["input", "hidden", "list"]
  static values  = { color: { type: String, default: "badge-outline" } }

  connect() {
    this.#render()
  }

  // Called on keydown in the text input
  onKeydown(event) {
    if (event.key === "Enter" || event.key === ",") {
      event.preventDefault()
      this.#addFromInput()
    }
    if (event.key === "Backspace" && this.inputTarget.value === "") {
      this.#removeLast()
    }
  }

  // Called on blur so pasting a value and tabbing away still adds the tag
  onBlur() {
    this.#addFromInput()
  }

  remove(event) {
    const idx = parseInt(event.currentTarget.dataset.tagsIndex)
    const vals = this.#values()
    vals.splice(idx, 1)
    this.#setValues(vals)
    this.#render()
  }

  // ── Private ───────────────────────────────────────────────────────────────

  #addFromInput() {
    const raw = this.inputTarget.value
    // split on commas or newlines so pasting multiple works
    const entries = raw.split(/[,\n]+/).map(v => v.trim()).filter(Boolean)
    if (!entries.length) return

    const vals = this.#values()
    entries.forEach(e => { if (!vals.includes(e)) vals.push(e) })
    this.#setValues(vals)
    this.inputTarget.value = ""
    this.#render()
  }

  #removeLast() {
    const vals = this.#values()
    if (!vals.length) return
    vals.pop()
    this.#setValues(vals)
    this.#render()
  }

  #values() {
    return this.hiddenTarget.value.split("\n").map(v => v.trim()).filter(Boolean)
  }

  #setValues(arr) {
    this.hiddenTarget.value = arr.join("\n")
  }

  #render() {
    const vals = this.#values()
    this.listTarget.innerHTML = vals.map((v, i) => `
      <span class="badge ${this.colorValue} font-mono text-xs gap-1 py-3">
        ${this.#escape(v)}
        <button type="button"
                class="opacity-50 hover:opacity-100 cursor-pointer leading-none"
                data-action="click->tags#remove"
                data-tags-index="${i}"
                title="Remove">✕</button>
      </span>
    `).join("")
  }

  #escape(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")
  }
}
