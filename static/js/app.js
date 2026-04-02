/**
 * Vuln Platform — client-side JavaScript
 *
 * VULN: DOM-based XSS — reads URL hash and writes to innerHTML without sanitisation.
 */

document.addEventListener("DOMContentLoaded", function () {
  // VULN: DOM XSS — hash fragment injected into page without escaping
  var hashContent = window.location.hash.substring(1);
  if (hashContent) {
    var banner = document.createElement("div");
    banner.style.cssText =
      "background:#e94560;color:#fff;padding:8px;text-align:center;";
    // VULN: innerHTML with unsanitised user input
    banner.innerHTML = decodeURIComponent(hashContent);
    document.body.insertBefore(banner, document.body.firstChild);
  }

  // Auto-dismiss alerts after 5 seconds
  var alerts = document.querySelectorAll(".alert");
  alerts.forEach(function (el) {
    setTimeout(function () {
      el.style.display = "none";
    }, 5000);
  });
});
