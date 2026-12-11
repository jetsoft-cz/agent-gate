// agent-gate theme. Loaded render-blocking in <head> as a static same-origin
// file (CSP script-src 'self'), so the page never flashes the wrong theme.
//
// The choice lives only in this browser's localStorage under one key
// ("agent-gate-theme": "light" or "dark"; absent = follow the browser's
// prefers-color-scheme). Nothing goes to the server: no network access, no
// cookie. It sets data-theme (light / dark) and data-js on <html> and wires
// the buttons with data-theme-choice (auto / light / dark), which the
// stylesheet shows only when data-js is set. Without JavaScript the page
// simply follows the browser.
(function () {
  "use strict";
  var KEY = "agent-gate-theme";
  var root = document.documentElement;

  function stored() {
    try {
      var v = window.localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "auto";
    } catch (e) {
      return "auto";
    }
  }

  function apply(choice) {
    if (choice === "light" || choice === "dark") {
      root.setAttribute("data-theme", choice);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function mark(choice) {
    var buttons = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-pressed", buttons[i].getAttribute("data-theme-choice") === choice ? "true" : "false");
    }
  }

  function choose(choice) {
    try {
      if (choice === "light" || choice === "dark") {
        window.localStorage.setItem(KEY, choice);
      } else {
        window.localStorage.removeItem(KEY);
      }
    } catch (e) {
      // storage unavailable (private mode, blocked): the choice lasts for this page only
    }
    apply(choice);
    mark(choice);
  }

  apply(stored());
  root.setAttribute("data-js", "");

  document.addEventListener("DOMContentLoaded", function () {
    var current = root.getAttribute("data-theme") || "auto";
    mark(current);
    var buttons = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function () {
        choose(this.getAttribute("data-theme-choice"));
      });
    }
  });
})();
