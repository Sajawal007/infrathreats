import { Controller } from "@hotwired/stimulus"

// Reloads the current page every `interval` ms until the element is removed
// from the DOM (i.e. the analysis is no longer pending).
//
// Usage:
//   <div data-controller="polling" data-polling-interval-value="4000"></div>
export default class extends Controller {
  static values = { interval: { type: Number, default: 4000 } }

  connect() {
    this.timer = setInterval(() => {
      // Use Turbo.visit so navigation is handled via Turbo (no full reload flash).
      if (window.Turbo) {
        window.Turbo.visit(window.location.href, { action: "replace" })
      } else {
        window.location.reload()
      }
    }, this.intervalValue)
  }

  disconnect() {
    clearInterval(this.timer)
  }
}
