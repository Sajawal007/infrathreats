import { Controller } from "@hotwired/stimulus"

// Shows a spinner and disables the submit button while the form submits.
export default class extends Controller {
  static targets = ["button", "label", "input"]

  start() {
    if (this.hasButtonTarget) {
      this.buttonTarget.disabled = true
      this.buttonTarget.classList.add("loading", "loading-spinner")
    }
    if (this.hasLabelTarget) {
      this.labelTarget.textContent = "Extracting…"
    }
    if (this.hasInputTarget) {
      this.inputTarget.readOnly = true
    }
  }
}
