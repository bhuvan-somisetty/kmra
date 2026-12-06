package reporter

import (
	"html/template"
	"io"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
)

// HTMLReporter formats scan results into a self-contained HTML security dashboard document.
type HTMLReporter struct{}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0A0D0C">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='%230A0D0C'/><path d='M32 11 50 18v13c0 11.5-7.6 19.6-18 23-10.4-3.4-18-11.5-18-23V18z' fill='none' stroke='%232BD9A0' stroke-width='3.2' stroke-linejoin='round'/><path d='m24 32.5 6 6 11-12' fill='none' stroke='%23ECE8DF' stroke-width='3.6' stroke-linecap='round' stroke-linejoin='round'/></svg>">
<title>kmra · {{ .Target }}</title>
<meta name="description" content="kmra security report: score {{ .Summary.SecurityScore }}/100, {{ .Summary.TotalViolations }} findings across {{ .Summary.TotalResources.Total }} Kubernetes resources.">
<meta property="og:title" content="kmra security report · grade {{ .Summary.Grade }}">
<meta property="og:description" content="{{ .Summary.TotalViolations }} findings across {{ .Summary.TotalResources.Total }} Kubernetes resources, scanned against CIS-aligned rules.">
<meta property="og:type" content="website">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,300;0,6..72,400;1,6..72,300;1,6..72,400&family=Geist:wght@300;400;500;600&family=Geist+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root {
  --ink: #0A0D0C;
  --ink-2: #101513;
  --ink-3: #161D1A;
  --line: rgba(236, 232, 223, 0.08);
  --line-strong: rgba(236, 232, 223, 0.16);
  --ivory: #ECE8DF;
  --muted: #9A9F97;
  --faint: #5F655F;
  --jade: #2BD9A0;
  --jade-soft: rgba(43, 217, 160, 0.12);
  --critical: #FF5D5D;
  --high: #FF9A3D;
  --medium: #E9CF6B;
  --low: #8FA6BA;
  --serif: "Newsreader", "Iowan Old Style", Georgia, serif;
  --sans: "Geist", -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: "Geist Mono", ui-monospace, "SFMono-Regular", Consolas, monospace;
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}
* { box-sizing: border-box; }
html { background: var(--ink); }
body {
  margin: 0; min-height: 100vh; color: var(--ivory); background: var(--ink);
  font: 400 15px/1.6 var(--sans); -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}
/* Slow, quiet light field with film grain */
.atmos { position: fixed; inset: -20%; z-index: 0; pointer-events: none;
  background:
    radial-gradient(40% 35% at 18% 12%, rgba(43, 217, 160, 0.16), transparent 70%),
    radial-gradient(45% 40% at 88% 8%, rgba(236, 232, 223, 0.07), transparent 70%),
    radial-gradient(50% 45% at 70% 95%, rgba(43, 217, 160, 0.06), transparent 70%);
  filter: blur(20px); animation: drift 40s var(--ease) infinite alternate; }
.grain { position: fixed; inset: 0; z-index: 1; pointer-events: none; opacity: 0.07; mix-blend-mode: overlay;
  background-image: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='160' height='160'><filter id='n'><feTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='3' stitchTiles='stitch'/></filter><rect width='100%' height='100%' filter='url(%23n)'/></svg>"); }
@keyframes drift { from { transform: translate3d(0, 0, 0) scale(1); } to { transform: translate3d(-3%, 2%, 0) scale(1.06); } }
@keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: none; } }
@keyframes sweep { from { stroke-dashoffset: 326.73; } }
@keyframes grow { from { transform: scaleX(0); } }
.wrap { position: relative; z-index: 2; max-width: 1180px; margin: 0 auto; padding: 0 32px 96px; }
.reveal { animation: rise 0.9s var(--ease) both; }
.reveal:nth-child(2) { animation-delay: 0.08s; } .reveal:nth-child(3) { animation-delay: 0.16s; } .reveal:nth-child(4) { animation-delay: 0.24s; }

/* Top bar */
nav { display: flex; align-items: center; justify-content: space-between; padding: 28px 0; border-bottom: 1px solid var(--line); }
.brand { display: flex; align-items: baseline; gap: 12px; }
.brand b { font: 400 26px/1 var(--serif); font-style: italic; letter-spacing: -0.01em; }
.brand span { font: 500 11px/1 var(--mono); letter-spacing: 0.18em; text-transform: uppercase; color: var(--muted); }
.meta { display: flex; gap: 22px; font: 400 12px/1 var(--mono); color: var(--muted); }
.meta i { font-style: normal; color: var(--ivory); }
.dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--jade); box-shadow: 0 0 12px var(--jade); margin-right: 8px; vertical-align: 1px; }

/* Hero */
.hero { display: grid; grid-template-columns: 1.35fr 1fr; gap: 56px; align-items: center; padding: 72px 0 56px; }
.eyebrow { font: 500 11px/1 var(--mono); letter-spacing: 0.22em; text-transform: uppercase; color: var(--jade); margin: 0 0 22px; }
h1 { font: 300 clamp(44px, 6vw, 76px)/1.02 var(--serif); letter-spacing: -0.025em; margin: 0; }
h1 em { font-style: italic; color: var(--muted); }
.lede { max-width: 520px; margin: 26px 0 0; color: var(--muted); font-size: 16px; }
.lede code { font: 400 13px var(--mono); color: var(--ivory); background: var(--ink-3); border: 1px solid var(--line); padding: 2px 7px; border-radius: 6px; word-break: break-all; }
.gauge { justify-self: end; position: relative; width: 300px; height: 300px; }
.gauge svg { width: 100%; height: 100%; transform: rotate(-90deg); }
.gauge .track { stroke: var(--line-strong); }
.gauge .arc { stroke-linecap: round; animation: sweep 1.6s var(--ease) both; }
.gauge.good .arc { stroke: var(--jade); filter: drop-shadow(0 0 10px rgba(43, 217, 160, 0.45)); }
.gauge.fair .arc { stroke: var(--medium); }
.gauge.poor .arc { stroke: var(--critical); }
.gauge .center { position: absolute; inset: 0; display: grid; place-content: center; text-align: center; }
.gauge .grade { font: 300 92px/0.9 var(--serif); letter-spacing: -0.04em; }
.gauge .score { font: 500 12px/1 var(--mono); letter-spacing: 0.18em; color: var(--muted); margin-top: 14px; text-transform: uppercase; }

/* Stat strip */
.stats { display: grid; grid-template-columns: repeat(5, 1fr); border: 1px solid var(--line); border-radius: 18px; overflow: hidden;
  background: linear-gradient(180deg, rgba(236, 232, 223, 0.025), transparent); backdrop-filter: blur(6px); }
.stat { padding: 26px 26px 24px; border-right: 1px solid var(--line); }
.stat:last-child { border-right: 0; }
.stat dt { font: 500 11px/1 var(--mono); letter-spacing: 0.16em; text-transform: uppercase; color: var(--muted); }
.stat dd { margin: 14px 0 0; font: 300 44px/1 var(--serif); letter-spacing: -0.02em; }
.stat.critical dd { color: var(--critical); } .stat.high dd { color: var(--high); }

/* Panels */
.panels { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 20px; }
.panel { border: 1px solid var(--line); border-radius: 18px; padding: 28px; background: rgba(16, 21, 19, 0.6); }
.panel h2, .section-head h2 { font: 400 24px/1.2 var(--serif); margin: 0 0 22px; letter-spacing: -0.01em; }
.bar { display: grid; grid-template-columns: 130px 1fr 44px; align-items: center; gap: 16px; margin: 14px 0; font-size: 13px; color: var(--muted); }
.bar .rail { height: 6px; border-radius: 6px; background: var(--ink-3); overflow: hidden; }
.bar .fill { height: 100%; border-radius: 6px; transform-origin: left; animation: grow 1.2s var(--ease) both; background: var(--ivory); }
.bar .fill.critical { background: var(--critical); } .bar .fill.high { background: var(--high); }
.bar .fill.medium { background: var(--medium); } .bar .fill.low { background: var(--low); }
.bar .fill.cat { background: linear-gradient(90deg, var(--jade), rgba(43, 217, 160, 0.4)); }
.bar b { font: 500 13px var(--mono); color: var(--ivory); text-align: right; }

/* Findings */
.section-head { display: flex; align-items: end; justify-content: space-between; gap: 20px; margin: 72px 0 20px; flex-wrap: wrap; }
.section-head h2 { margin: 0; font-size: 34px; }
.section-head p { margin: 6px 0 0; color: var(--muted); font-size: 14px; }
.tools { display: flex; gap: 10px; flex-wrap: wrap; }
.chip { font: 500 12px/1 var(--mono); letter-spacing: 0.06em; color: var(--muted); background: transparent; border: 1px solid var(--line-strong);
  padding: 10px 14px; border-radius: 999px; cursor: pointer; transition: all 0.3s var(--ease); }
.chip:hover { color: var(--ivory); border-color: var(--ivory); }
.chip[aria-pressed="true"] { color: var(--ink); background: var(--ivory); border-color: var(--ivory); }
.search { font: 400 13px var(--sans); color: var(--ivory); background: var(--ink-2); border: 1px solid var(--line-strong); border-radius: 999px; padding: 10px 16px; width: 240px; outline: none; transition: border-color 0.3s var(--ease); }
.search:focus { border-color: var(--jade); }
.list { border-top: 1px solid var(--line); }
details.finding { border-bottom: 1px solid var(--line); transition: background 0.3s var(--ease); }
details.finding:hover, details.finding[open] { background: rgba(236, 232, 223, 0.02); }
summary { list-style: none; cursor: pointer; display: grid; grid-template-columns: 96px 90px 1fr 220px 18px; gap: 20px; align-items: center; padding: 20px 8px; }
summary::-webkit-details-marker { display: none; }
summary:focus-visible { outline: 1px solid var(--jade); outline-offset: -1px; }
.sev { font: 500 11px/1 var(--mono); letter-spacing: 0.12em; display: inline-flex; align-items: center; gap: 8px; }
.sev::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; box-shadow: 0 0 10px currentColor; }
.sev.CRITICAL { color: var(--critical); } .sev.HIGH { color: var(--high); } .sev.MEDIUM { color: var(--medium); } .sev.LOW { color: var(--low); }
.rid { font: 500 13px var(--mono); color: var(--ivory); }
.msg { color: var(--ivory); } .msg small { display: block; color: var(--muted); font-size: 12.5px; margin-top: 3px; }
.loc { font: 400 12px var(--mono); color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: right; }
.chev { color: var(--faint); transition: transform 0.4s var(--ease); }
details[open] .chev { transform: rotate(45deg); color: var(--jade); }
.body { display: grid; grid-template-columns: 1fr 1fr; gap: 28px; padding: 4px 8px 28px 214px; color: var(--muted); font-size: 14px; }
.body h3 { font: 500 11px/1 var(--mono); letter-spacing: 0.16em; text-transform: uppercase; color: var(--faint); margin: 0 0 10px; }
.body p { margin: 0; color: var(--ivory); }
.body a { color: var(--jade); text-decoration: none; border-bottom: 1px solid rgba(43, 217, 160, 0.3); }
.body a:hover { border-color: var(--jade); }
.empty { padding: 80px 0; text-align: center; }
.empty b { display: block; font: 300 italic 44px/1.1 var(--serif); }
.empty span { color: var(--muted); }
.none { display: none; padding: 40px 8px; color: var(--muted); }
footer { margin-top: 80px; padding-top: 28px; border-top: 1px solid var(--line); display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap; font: 400 12px/1.6 var(--mono); color: var(--faint); }
footer a { color: var(--muted); text-decoration: none; } footer a:hover { color: var(--ivory); }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }

@media (max-width: 900px) {
  .hero, .panels { grid-template-columns: 1fr; }
  .gauge { justify-self: start; width: 240px; height: 240px; }
  .stats { grid-template-columns: repeat(2, 1fr); }
  .stat { border-bottom: 1px solid var(--line); }
  summary { grid-template-columns: 88px 1fr 18px; }
  summary .rid, summary .loc { display: none; }
  .body { grid-template-columns: 1fr; padding-left: 8px; }
  .meta { display: none; }
  .wrap { padding: 0 18px 64px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
}
@media print {
  .atmos, .grain, .tools { display: none; }
  body { background: #fff; color: #111; }
}
</style>
</head>
<body>
<div class="atmos" aria-hidden="true"></div>
<div class="grain" aria-hidden="true"></div>
<div class="wrap">
  <nav class="reveal">
    <div class="brand"><b>kmra</b><span>KubeManifest Risk Analyzer</span></div>
    <div class="meta">
      <span><span class="dot"></span>{{ .Timestamp.Format "02 Jan 2006 · 15:04 MST" }}</span>
      <span>scan <i>{{ .DurationMs }} ms</i></span>
      {{ if .ToolVersion }}<span>version <i>{{ .ToolVersion }}</i></span>{{ end }}
    </div>
  </nav>

  <header class="hero">
    <div class="reveal">
      <p class="eyebrow">Security posture report</p>
      <h1>{{ if eq .Summary.TotalViolations 0 }}Clean.<br><em>Nothing to fix.</em>{{ else }}{{ .Summary.TotalViolations }} findings<br><em>across {{ .Summary.TotalResources.Total }} resources.</em>{{ end }}</h1>
      <p class="lede">Static analysis of <code>{{ .Target }}</code> against {{ if .Rules }}{{ .Rules }} triggered rules from {{ end }}kmra's CIS-aligned Kubernetes rule set{{ if .Summary.SuppressedCount }}, with {{ .Summary.SuppressedCount }} findings accepted through <code>kmra.io/ignore</code>{{ end }}.</p>
    </div>
    <div class="gauge {{ .ScoreTone }} reveal" role="img" aria-label="Security score {{ .Summary.SecurityScore }} out of 100, grade {{ .Summary.Grade }}">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle class="track" cx="60" cy="60" r="52" fill="none" stroke-width="2"></circle>
        <circle class="arc" cx="60" cy="60" r="52" fill="none" stroke-width="3" stroke-dasharray="326.73" stroke-dashoffset="{{ printf "%.2f" .GaugeDash }}"></circle>
      </svg>
      <div class="center"><div class="grade">{{ .Summary.Grade }}</div><div class="score">{{ .Summary.SecurityScore }} / 100</div></div>
    </div>
  </header>

  <dl class="stats reveal">
    <div class="stat"><dt>Resources</dt><dd>{{ .Summary.TotalResources.Total }}</dd></div>
    <div class="stat critical"><dt>Critical</dt><dd>{{ .Summary.CriticalCount }}</dd></div>
    <div class="stat high"><dt>High</dt><dd>{{ .Summary.HighCount }}</dd></div>
    <div class="stat"><dt>Medium · Low</dt><dd>{{ .Summary.MediumCount }}<span style="color:var(--faint)"> / </span>{{ .Summary.LowCount }}</dd></div>
    <div class="stat"><dt>Files</dt><dd>{{ len .ScannedFiles }}</dd></div>
  </dl>

  {{ if .Violations }}
  <section class="panels">
    <div class="panel reveal">
      <h2>By severity</h2>
      {{ range .Severities }}<div class="bar"><span>{{ .Name }}</span><div class="rail"><div class="fill {{ .Class }}" style="width: {{ printf "%.1f" .Pct }}%"></div></div><b>{{ .Count }}</b></div>{{ end }}
    </div>
    <div class="panel reveal">
      <h2>By category</h2>
      {{ range .Categories }}<div class="bar"><span>{{ .Name }}</span><div class="rail"><div class="fill cat" style="width: {{ printf "%.1f" .Pct }}%"></div></div><b>{{ .Count }}</b></div>{{ end }}
    </div>
  </section>

  <div class="section-head">
    <div><h2>Findings</h2><p id="count" aria-live="polite">Showing all {{ len .Violations }}</p></div>
    <div class="tools" role="group" aria-label="Filter findings">
      <button class="chip" data-sev="ALL" aria-pressed="true">All</button>
      <button class="chip" data-sev="CRITICAL" aria-pressed="false">Critical</button>
      <button class="chip" data-sev="HIGH" aria-pressed="false">High</button>
      <button class="chip" data-sev="MEDIUM" aria-pressed="false">Medium</button>
      <button class="chip" data-sev="LOW" aria-pressed="false">Low</button>
      <label class="sr" for="q">Search findings</label>
      <input class="search" id="q" type="search" placeholder="Search rule, resource, file">
    </div>
  </div>

  <div class="list" id="list">
    {{ range .Violations }}
    <details class="finding" data-sev="{{ .Severity }}">
      <summary>
        <span class="sev {{ .Severity }}">{{ .Severity }}</span>
        <span class="rid">{{ .RuleID }}</span>
        <span class="msg">{{ .Message }}<small>{{ .RuleName }} · {{ .Kind }}/{{ .ResourceName }}{{ if .Namespace }} · {{ .Namespace }}{{ end }}</small></span>
        <span class="loc">{{ .FilePath }}{{ if .Line }}:{{ .Line }}{{ end }}</span>
        <span class="chev" aria-hidden="true">+</span>
      </summary>
      <div class="body">
        <div><h3>Remediation</h3><p>{{ .Remediation }}</p></div>
        <div><h3>Benchmark</h3><p>{{ .CISBenchmark }}</p>
          <h3 style="margin-top:18px">References</h3><p><a href="{{ .Reference }}" target="_blank" rel="noopener">Hardening guide</a> &nbsp; <a href="{{ .K8sDocURL }}" target="_blank" rel="noopener">Kubernetes docs</a></p></div>
      </div>
    </details>
    {{ end }}
    <p class="none" id="none">No findings match this filter.</p>
  </div>
  {{ else }}
  <div class="empty reveal"><b>No security findings.</b><span>Every scanned resource passed the active rules.</span></div>
  {{ end }}

  <footer>
    <span>Generated by <a href="https://github.com/bhuvan-somisetty/kmra">kmra</a> · static analysis, no cluster access needed</span>
    <span>{{ .Summary.TotalResources.Deployments }} deployments · {{ .Summary.TotalResources.Pods }} pods · {{ .Summary.TotalResources.Jobs }} jobs · {{ .Summary.TotalResources.Others }} other</span>
  </footer>
</div>
<script>
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  var chips = Array.prototype.slice.call(document.querySelectorAll(".chip"));
  var q = document.getElementById("q"), count = document.getElementById("count"), none = document.getElementById("none");
  if (!rows.length || !q) return;
  var sev = "ALL";
  function apply() {
    var term = q.value.trim().toLowerCase(), shown = 0;
    rows.forEach(function (r) {
      var ok = (sev === "ALL" || r.dataset.sev === sev) && (!term || r.textContent.toLowerCase().indexOf(term) !== -1);
      r.style.display = ok ? "" : "none";
      if (ok) shown++;
    });
    none.style.display = shown ? "none" : "block";
    count.textContent = shown === rows.length ? "Showing all " + shown : "Showing " + shown + " of " + rows.length;
  }
  chips.forEach(function (c) {
    c.addEventListener("click", function () {
      sev = c.dataset.sev;
      chips.forEach(function (o) { o.setAttribute("aria-pressed", String(o === c)); });
      apply();
    });
  });
  q.addEventListener("input", apply);
})();
</script>
</body>
</html>`

func (hr *HTMLReporter) Render(report *domain.Report, w io.Writer) error {
	tmpl, err := template.New("htmlReport").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, newHTMLView(report))
}
