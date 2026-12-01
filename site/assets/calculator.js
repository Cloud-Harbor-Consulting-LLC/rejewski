// SPDX-License-Identifier: MIT
// Rejewski ROI calculator. Runs in the browser only; nothing is sent anywhere.
// Rule from docs/phs-security-roi-model-v0.1.md: no dollar figure for risk avoided
// unless the reader supplies their own breach cost, likelihood, and reduction.
(function () {
  "use strict";

  function num(id) {
    var v = document.getElementById(id).value.trim();
    if (v === "") { return null; }
    var n = Number(v);
    return isFinite(n) && n >= 0 ? n : null;
  }
  function money(n) {
    if (n >= 1e6) { return "$" + (n / 1e6).toFixed(2) + "M"; }
    if (n >= 1e4) { return "$" + Math.round(n / 1e3) + "K"; }
    return "$" + Math.round(n).toLocaleString("en-US");
  }
  function set(id, text) { document.getElementById(id).textContent = text; }

  function compute() {
    var employees = num("employees"), low = num("mfa-low"), high = num("mfa-high");
    if (employees !== null && low !== null && high !== null) {
      var a = employees * Math.min(low, high) * 12, b = employees * Math.max(low, high) * 12;
      set("out-mfa", a === b ? money(a) : money(a) + " to " + money(b));
    } else {
      set("out-mfa", "-");
    }

    var readers = num("readers"), dwell = num("dwell");
    if (readers !== null && dwell !== null) {
      var days = readers * dwell;
      set("out-window", days.toLocaleString("en-US") + " account-days");
      set("out-window-note", readers + " reader-role accounts x " + dwell +
        " days: the account-days an attacker could read your Conditional Access policies without an audit record.");
    } else {
      set("out-window", "-");
      set("out-window-note", "Enter your reader-role count.");
    }

    var breach = num("breach"), likelihood = num("likelihood"), reduction = num("reduction"), fix = num("fixcost");
    if (breach !== null && likelihood !== null && reduction !== null && likelihood <= 100 && reduction <= 100) {
      var avoided = breach * (likelihood / 100) * (reduction / 100);
      set("out-avoided", money(avoided));
      var note = money(breach) + " x " + likelihood + "% x " + reduction + "%, all your figures.";
      if (fix !== null) {
        var net = avoided - fix;
        note += " Net of " + money(fix) + " in fixes: " + (net < 0 ? "-" : "") + money(Math.abs(net)) + " per year.";
      }
      set("out-avoided-note", note);
    } else {
      set("out-avoided", "-");
      set("out-avoided-note", "Enter your breach cost, likelihood, and reduction.");
    }
  }

  document.getElementById("calc").addEventListener("input", compute);
  document.getElementById("calc").addEventListener("submit", function (e) { e.preventDefault(); });
  compute();
})();
