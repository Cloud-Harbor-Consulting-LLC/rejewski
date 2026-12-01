// SPDX-License-Identifier: MIT
// Replays a Rejewski run from site/data/run.json at the timing in its replay log.
// Counts only: run.json carries no account names, IDs, or response bodies.
(function () {
  "use strict";

  var term = document.getElementById("term");
  var playBtn = document.getElementById("play");
  var restartBtn = document.getElementById("restart");
  var speedBtn = document.getElementById("speed");
  var allBtn = document.getElementById("all");
  var clock = document.getElementById("clock");

  var lines = [];      // [{t: seconds, html: string}]
  var shown = 0;
  var elapsed = 0;     // replay seconds
  var speed = 1;
  var timer = null;
  var last = 0;

  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }
  function mmss(sec) {
    sec = Math.max(0, Math.floor(sec));
    var m = Math.floor(sec / 60), s = sec % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }
  function span(cls, text) { return '<span class="' + cls + '">' + esc(text) + "</span>"; }
  function pad(s, n) { s = String(s); while (s.length < n) { s += " "; } return s; }

  function buildLines(run) {
    var out = [];
    out.push({ t: 0, html: span("prompt", "$ ") + esc("rejewski run " + run.run_id + "   # " + run.date + ", lab tenant") });
    out.push({ t: 0, html: span("dim", "  consent record " + (run.consent_record || "on file") + ": " +
      run.techniques_consented.length + " techniques, read only") });
    run.events.forEach(function (e) {
      var head = span("t", "[" + mmss(e.t) + "] ");
      var status = e.outcome === "success" ? span("ok", String(e.status)) : span("warn", e.status ? String(e.status) : "---");
      var line;
      if (e.kind === "token") {
        var what = e.flow === "ropc"
          ? "sign-in, password only (no MFA prompt on this flow)"
          : "token reused silently from the cache";
        line = head + esc(pad("token", 7)) + status + "  " + esc(what) + span("dim", "  " + e.technique);
      } else {
        var result = e.outcome === "success"
          ? esc(e.rows + (e.rows === 1 ? " row" : " rows"))
          : span("warn", e.note === "documented block" ? "blocked: test account has no mailbox" : (e.note || "error"));
        line = head + esc(pad(e.method, 7)) + status + "  " + esc(pad(e.path, 52)) + "  " + result +
          span("dim", "  " + e.technique + " " + e.surface);
      }
      out.push({ t: e.t, html: line });
    });
    var end = run.duration_seconds;
    var high = run.findings.filter(function (f) { return f.severity === "high"; }).length;
    var med = run.findings.filter(function (f) { return f.severity === "medium"; }).length;
    out.push({ t: end, html: span("t", "[" + mmss(end) + "] ") + esc("session teardown: token cache deleted") });
    out.push({ t: end, html: span("prompt", "$ ") + esc(run.findings.length + " findings: " + high + " high, " + med +
      " medium. Full report: report/") });
    return out;
  }

  function render() {
    while (shown < lines.length && lines[shown].t <= elapsed) {
      var div = document.createElement("div");
      div.innerHTML = lines[shown].html;
      term.appendChild(div);
      shown += 1;
    }
    term.scrollTop = term.scrollHeight;
    clock.textContent = mmss(elapsed) + " / " + mmss(lines.length ? lines[lines.length - 1].t : 0);
    if (shown >= lines.length) { stop(); playBtn.textContent = "Play"; }
  }

  function tick(now) {
    if (!timer) { return; }
    elapsed += ((now - last) / 1000) * speed;
    last = now;
    render();
    if (timer) { timer = requestAnimationFrame(tick); }
  }
  function start() {
    if (shown >= lines.length) { reset(); }
    last = performance.now();
    timer = requestAnimationFrame(tick);
    playBtn.textContent = "Pause";
  }
  function stop() { if (timer) { cancelAnimationFrame(timer); } timer = null; }
  function reset() { stop(); term.innerHTML = ""; shown = 0; elapsed = 0; render(); }

  playBtn.addEventListener("click", function () {
    if (timer) { stop(); playBtn.textContent = "Play"; } else { start(); }
  });
  restartBtn.addEventListener("click", function () { reset(); start(); });
  speedBtn.addEventListener("click", function () {
    speed = speed === 1 ? 4 : 1;
    speedBtn.textContent = "Speed: " + speed + "x";
    speedBtn.setAttribute("aria-pressed", speed === 4 ? "true" : "false");
  });
  allBtn.addEventListener("click", function () {
    stop(); elapsed = lines.length ? lines[lines.length - 1].t : 0; render(); playBtn.textContent = "Play";
  });

  function fillTables(run) {
    var tbody = document.getElementById("surfaces");
    run.events.filter(function (e) { return e.kind === "graph"; }).forEach(function (e) {
      var tr = document.createElement("tr");
      var result = e.outcome === "success" ? (e.rows + "") : (e.note === "documented block" ? "blocked: no mailbox" : (e.note || "error"));
      tr.innerHTML = "<td>" + esc(e.surface) + "</td><td><code>" + esc(e.method + " " + e.path) + "</code></td><td>" +
        esc(e.technique) + '</td><td class="num">' + esc(result) + "</td>";
      tbody.appendChild(tr);
    });
    var fbody = document.getElementById("findings");
    run.findings.forEach(function (f) {
      var tr = document.createElement("tr");
      var control = f.reference
        ? '<a href="' + esc(f.reference) + '" rel="noopener">' + esc(f.control) + "</a>"
        : esc(f.control || "");
      tr.innerHTML = "<td><strong>" + esc(f.technique) + "</strong> " + esc(f.name) + '</td><td><span class="sev sev-' +
        esc(f.severity) + '">' + esc(f.severity) + "</span></td><td>" + control + "</td>";
      fbody.appendChild(tr);
    });
    document.getElementById("run-lede").textContent = "A replay of run " + run.run_id + " (" + run.date +
      "), at the timing in its replay log: " + run.events.length + " calls in " + run.duration_seconds + " seconds.";
  }

  fetch("data/run.json", { cache: "no-cache" })
    .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); })
    .then(function (run) {
      lines = buildLines(run);
      fillTables(run);
      var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced) { elapsed = lines[lines.length - 1].t; }
      render();
    })
    .catch(function () {
      term.textContent = "The run data did not load. The full report is at report/.";
    });
})();
