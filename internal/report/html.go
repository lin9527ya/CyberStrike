package report

import (
	"fmt"
	"html/template"
	"strings"
)

const reportHTMLTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberStrike Engagement Report — {{.GeneratedAt}}</title>
<style>
:root { color-scheme: light; --bg:#f6f7f9; --panel:#fff; --text:#1c2430; --muted:#5c6875; --line:#dde2e8; --accent:#1f5fa8; --warn:#9a5b00; }
* { box-sizing: border-box; }
body { margin:0; padding:32px; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans SC",sans-serif; color:var(--text); background:var(--bg); }
main { max-width:1100px; margin:0 auto; }
h1 { font-size:26px; margin:0 0 6px; }
h2 { font-size:18px; margin:30px 0 10px; border-bottom:1px solid var(--line); padding-bottom:6px; }
h3 { font-size:15px; margin:18px 0 8px; }
.meta { color:var(--muted); margin-bottom:20px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:16px 0 24px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
.card .num { font-size:22px; font-weight:700; }
.card .label { color:var(--muted); font-size:12px; }
section { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px 18px; margin:14px 0; overflow-x:auto; }
table { width:100%; border-collapse:collapse; font-size:12.5px; }
th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; word-break:break-word; }
th { color:var(--muted); font-weight:600; white-space:nowrap; }
code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; }
.empty { color:var(--muted); }
.pill { display:inline-block; padding:1px 7px; border-radius:999px; background:#eef3fa; color:var(--accent); font-size:11.5px; margin:0 4px 4px 0; }
footer { color:var(--muted); font-size:12px; margin-top:24px; }
@media print { body { background:#fff; padding:0; } section { break-inside:avoid; border-color:#bbb; } h2 { break-after:avoid; } }
</style>
</head>
<body>
<main>
<h1>CyberStrike Engagement Report</h1>
<div class="meta">Generated: <code>{{.GeneratedAt}}</code>{{if .VRF}} · VRF filter: <code>{{.VRF}}</code>{{end}} · advisory ATT&amp;CK mapping</div>
<div class="cards">
  <div class="card"><div class="num">{{.Summary.Sessions}}</div><div class="label">Sessions</div></div>
  <div class="card"><div class="num">{{.Summary.Tasks}}</div><div class="label">Tasks</div></div>
  <div class="card"><div class="num">{{.Summary.Nodes}} / {{.Summary.Edges}}</div><div class="label">World nodes / edges</div></div>
  <div class="card"><div class="num">{{.Summary.SecretNodes}} / {{.Summary.IdentityNodes}}</div><div class="label">Secret / identity nodes</div></div>
  <div class="card"><div class="num">{{.Summary.Footprints}}</div><div class="label">Footprints ({{.Summary.PendingFootprint}} pending cleanup)</div></div>
  <div class="card"><div class="num">{{.Summary.Techniques}}</div><div class="label">ATT&amp;CK techniques</div></div>
  <div class="card"><div class="num">{{.Summary.Payloads}}</div><div class="label">Payloads</div></div>
  <div class="card"><div class="num">{{.Summary.Events}}</div><div class="label">Outbox events</div></div>
</div>

<h2>ATT&amp;CK Coverage (advisory)</h2>
<section>
{{if .Attack}}
<table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Tasks</th><th>Capabilities</th></tr></thead><tbody>
{{range .Attack}}<tr><td><code>{{.TechniqueID}}</code></td><td>{{.Name}}</td><td>{{.Tactic}}</td><td>{{.Tasks}}</td><td>{{range .Capabilities}}<span class="pill">{{.}}</span>{{end}}</td></tr>
{{end}}</tbody></table>
{{else}}<p class="empty">No mapped capability tasks recorded.</p>{{end}}
</section>

<h2>Sessions</h2>
<section>
{{if .Sessions}}<table><thead><tr><th>Session</th><th>State</th><th>Hostname</th><th>Username</th><th>VRF</th></tr></thead><tbody>
{{range .Sessions}}<tr><td><code>{{.SessionID}}</code></td><td>{{.State}}</td><td>{{.Hostname}}</td><td>{{.Username}}</td><td>{{.VrfID}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No sessions recorded.</p>{{end}}
</section>

<h2>World Graph</h2>
<section>
{{if .Nodes}}<table><thead><tr><th>Entity</th><th>Type</th><th>Label</th><th>VRF</th><th>RoE</th></tr></thead><tbody>
{{range .Nodes}}<tr><td><code>{{.EntityID}}</code></td><td>{{.EntityType}}</td><td>{{.Label}}</td><td>{{.VrfID}}</td><td>{{.RoeScope}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No world-model entities recorded.</p>{{end}}
{{if .Edges}}<h3>Edges</h3><table><thead><tr><th>Source</th><th>Type</th><th>Destination</th></tr></thead><tbody>
{{range .Edges}}<tr><td><code>{{.Src}}</code></td><td>{{.EdgeType}}</td><td><code>{{.Dst}}</code></td></tr>
{{end}}</tbody></table>{{end}}
</section>

<h2>Task Ledger</h2>
<section>
{{if .Tasks}}<table><thead><tr><th>Task</th><th>Session</th><th>Capability</th><th>State</th><th>Error</th><th>Created</th></tr></thead><tbody>
{{range .Tasks}}<tr><td><code>{{.TaskID}}</code></td><td><code>{{.SessionID}}</code></td><td>{{.CapabilityID}}</td><td>{{.State}}</td><td>{{.ErrorCode}} {{.ErrorDetail}}</td><td>{{.CreatedAt}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No tasks recorded.</p>{{end}}
</section>

<h2>Footprint Cleanup</h2>
<section>
{{if .Footprints}}<table><thead><tr><th>Footprint</th><th>Session</th><th>Kind</th><th>Target</th><th>Cleanup</th><th>Status</th><th>Cleaned</th></tr></thead><tbody>
{{range .Footprints}}<tr><td><code>{{.FootprintID}}</code></td><td><code>{{.SessionID}}</code></td><td>{{.Kind}}</td><td>{{.Target}}</td><td>{{.CleanupCap}}</td><td>{{.Status}}</td><td>{{.CleanedAt}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No footprints recorded.</p>{{end}}
</section>

<h2>Payload Lineage</h2>
<section>
{{if .Payloads}}<table><thead><tr><th>Payload</th><th>Name</th><th>SHA-256</th><th>Listener</th><th>Created</th></tr></thead><tbody>
{{range .Payloads}}<tr><td><code>{{.PayloadID}}</code></td><td>{{.Name}}</td><td><code>{{.SHA256}}</code></td><td>{{.ListenerID}}</td><td>{{.CreatedAt}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No payloads recorded.</p>{{end}}
</section>

<h2>Audit Timeline (Outbox Events)</h2>
<section>
{{if .Events}}<table><thead><tr><th>Seq</th><th>Time</th><th>Topic</th><th>Aggregate</th><th>Trace</th></tr></thead><tbody>
{{range .Events}}<tr><td>{{.Seq}}</td><td>{{.Time}}</td><td>{{.Topic}}</td><td><code>{{.Aggregate}}</code></td><td><code>{{.TraceID}}</code></td></tr>
{{end}}</tbody></table>{{else}}<p class="empty">No events recorded.</p>{{end}}
</section>

<footer>Generated from CyberStrike Teamserver read models; secrets are represented by fingerprints only. ATT&amp;CK mapping is advisory reporting metadata and does not affect policy or execution. Print to PDF from a browser for a PDF copy.</footer>
</main>
</body>
</html>
`

var reportHTMLTmpl = template.Must(template.New("report").Parse(reportHTMLTemplate))

// HTML renders a self-contained, print-friendly HTML report (no scripts, all
// fields escaped by html/template). It can be printed to PDF from a browser.
func (s Snapshot) HTML() string {
	var b strings.Builder
	if err := reportHTMLTmpl.Execute(&b, s); err != nil {
		// Template execution against our own snapshot cannot fail for scalar
		// fields; fall back to a minimal escaped document if it ever does.
		return "<!doctype html><meta charset=\"utf-8\"><p>report rendering failed</p>"
	}
	return b.String()
}

// NavigatorLayer renders a minimal MITRE ATT&CK Navigator layer JSON
// highlighting mapped techniques from the report.
func (s Snapshot) NavigatorLayer() ([]byte, error) {
	type navTech struct {
		TechniqueID string `json:"techniqueID"`
		Score       int    `json:"score"`
		Comment     string `json:"comment,omitempty"`
		Enabled     bool   `json:"enabled"`
	}
	type layer struct {
		Name     string `json:"name"`
		Versions struct {
			Attack    string `json:"attack"`
			Navigator string `json:"navigator"`
		} `json:"versions"`
		Domain     string    `json:"domain"`
		Techniques []navTech `json:"techniques"`
	}
	l := layer{Name: "CyberStrike Engagement Coverage", Domain: "enterprise-attack"}
	l.Versions.Attack = "14"
	l.Versions.Navigator = "4.9"
	for _, a := range s.Attack {
		comment := strings.Join(a.Capabilities, ", ")
		if comment == "" {
			comment = fmt.Sprintf("%d task(s)", a.Tasks)
		}
		l.Techniques = append(l.Techniques, navTech{TechniqueID: a.TechniqueID, Score: a.Tasks, Comment: comment, Enabled: true})
	}
	return jsonMarshalIndent(l)
}
