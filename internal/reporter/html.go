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
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>kmra Security Scan Report - {{ .Target }}</title>
    <style>
        :root {
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --border-color: #334155;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #06b6d4;
            --low: #3b82f6;
            --success: #22c55e;
        }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            margin: 0;
            padding: 2rem;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }
        .title h1 {
            margin: 0;
            font-size: 1.8rem;
            color: #38bdf8;
        }
        .title p {
            margin: 0.5rem 0 0 0;
            color: var(--text-muted);
        }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 1.25rem;
            text-align: center;
        }
        .card .value {
            font-size: 2rem;
            font-weight: bold;
            margin-top: 0.5rem;
        }
        .score-box {
            background-color: var(--card-bg);
            border: 2px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
            display: flex;
            align-items: center;
            justify-content: space-around;
            margin-bottom: 2rem;
        }
        .grade {
            font-size: 4rem;
            font-weight: 800;
            color: var(--success);
        }
        table {
            width: 100%;
            border-collapse: collapse;
            background-color: var(--card-bg);
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border-color);
        }
        th, td {
            padding: 1rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }
        th {
            background-color: #090d16;
            color: #38bdf8;
            font-weight: 600;
        }
        .badge {
            display: inline-block;
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: bold;
            text-transform: uppercase;
        }
        .badge-CRITICAL { background-color: rgba(239, 68, 68, 0.2); color: var(--critical); border: 1px solid var(--critical); }
        .badge-HIGH { background-color: rgba(249, 115, 22, 0.2); color: var(--high); border: 1px solid var(--high); }
        .badge-MEDIUM { background-color: rgba(6, 182, 212, 0.2); color: var(--medium); border: 1px solid var(--medium); }
        .badge-LOW { background-color: rgba(59, 130, 246, 0.2); color: var(--low); border: 1px solid var(--low); }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="title">
                <h1>🛡️ KubeManifest Risk Analyzer Security Dashboard</h1>
                <p>Target: <strong>{{ .Target }}</strong> | Generated: {{ .Timestamp.Format "2006-01-02 15:04:05" }}</p>
            </div>
        </div>

        <div class="score-box">
            <div>
                <h2>Overall Security Score</h2>
                <p>Calculated rating across {{ .Summary.TotalResources.Total }} Kubernetes manifests</p>
            </div>
            <div class="grade">{{ .Summary.SecurityScore }} / 100 ({{ .Summary.Grade }})</div>
        </div>

        <div class="grid">
            <div class="card">
                <div style="color: var(--text-muted);">Total Violations</div>
                <div class="value">{{ .Summary.TotalViolations }}</div>
            </div>
            <div class="card">
                <div style="color: var(--critical);">Critical</div>
                <div class="value" style="color: var(--critical);">{{ .Summary.CriticalCount }}</div>
            </div>
            <div class="card">
                <div style="color: var(--high);">High</div>
                <div class="value" style="color: var(--high);">{{ .Summary.HighCount }}</div>
            </div>
            <div class="card">
                <div style="color: var(--medium);">Medium</div>
                <div class="value" style="color: var(--medium);">{{ .Summary.MediumCount }}</div>
            </div>
            <div class="card">
                <div style="color: var(--low);">Low</div>
                <div class="value" style="color: var(--low);">{{ .Summary.LowCount }}</div>
            </div>
        </div>

        <h2>Detected Security Violations ({{ len .Violations }})</h2>
        <table>
            <thead>
                <tr>
                    <th>Rule ID</th>
                    <th>Severity</th>
                    <th>Kind / Name</th>
                    <th>Category</th>
                    <th>Description</th>
                    <th>Remediation</th>
                </tr>
            </thead>
            <tbody>
                {{ range .Violations }}
                <tr>
                    <td><strong>{{ .RuleID }}</strong></td>
                    <td><span class="badge badge-{{ .Severity }}">{{ .Severity }}</span></td>
                    <td>{{ .Kind }} / {{ .ResourceName }}</td>
                    <td>{{ .Category }}</td>
                    <td>{{ .Message }}</td>
                    <td style="color: var(--text-muted); font-size: 0.9rem;">{{ .Remediation }}</td>
                </tr>
                {{ end }}
            </tbody>
        </table>
    </div>
</body>
</html>`

func (hr *HTMLReporter) Render(report *domain.Report, w io.Writer) error {
	tmpl, err := template.New("htmlReport").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, report)
}
