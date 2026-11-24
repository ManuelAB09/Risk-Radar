import html as html_lib
from datetime import datetime, timezone
from pathlib import Path


def generate_html_dashboard(enriched_df, ip_summary_df, blocklist_data, taxonomy, output_path):
    classes_cfg = taxonomy.get("classes", {})
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total_reqs = int(len(enriched_df))
    malicious_df = enriched_df[enriched_df["attack_type"] != "benign"]
    malicious_reqs = int(len(malicious_df))
    benign_reqs = total_reqs - malicious_reqs
    unique_ips = int(len(ip_summary_df))
    high_risk_ips = int((ip_summary_df["risk_level"] == "High").sum())
    medium_risk_ips = int((ip_summary_df["risk_level"] == "Medium").sum())
    max_risk_overall = float(ip_summary_df["max_risk"].max()) if unique_ips > 0 else 0.0

    vector_counts = malicious_df["attack_type"].value_counts()
    max_vec_count = int(vector_counts.max()) if len(vector_counts) > 0 else 1

    vector_bars_html = []
    for atk_key, count_val in vector_counts.items():
        meta = classes_cfg.get(atk_key, {})
        disp = html_lib.escape(meta.get("display_name", atk_key))
        color = html_lib.escape(meta.get("color", "#60a5fa"))
        pct = round((int(count_val) / max_vec_count) * 100.0, 1)
        vector_bars_html.append(
            f'<div class="bar-row">'
            f'<div class="bar-meta"><span class="bar-label">{disp}</span><span class="bar-val">{int(count_val)}</span></div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{color};"></div></div>'
            f'</div>'
        )
    if not vector_bars_html:
        vector_bars_html.append('<p class="muted">No malicious vectors detected in this log batch.</p>')

    owasp_counts = malicious_df["owasp_2025"].value_counts()
    max_owasp = int(owasp_counts.max()) if len(owasp_counts) > 0 else 1
    owasp_bars_html = []
    for owasp_name, count_val in owasp_counts.items():
        pct = round((int(count_val) / max_owasp) * 100.0, 1)
        owasp_bars_html.append(
            f'<div class="bar-row">'
            f'<div class="bar-meta"><span class="bar-label">{html_lib.escape(str(owasp_name))}</span><span class="bar-val">{int(count_val)}</span></div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:#38bdf8;"></div></div>'
            f'</div>'
        )
    if not owasp_bars_html:
        owasp_bars_html.append('<p class="muted">No OWASP Top 10:2025 hits detected.</p>')

    ip_rows_html = []
    for _, row in ip_summary_df.iterrows():
        lvl = str(row["risk_level"])
        badge_cls = lvl.lower().replace(" ", "-")
        ip_esc = html_lib.escape(str(row["ip"]))
        atk_esc = html_lib.escape(str(row["attack_types"]))
        owasp_esc = html_lib.escape(str(row["owasp_categories"]))
        status_esc = html_lib.escape(str(row["status_codes"]))
        ip_rows_html.append(
            f'<tr data-level="{html_lib.escape(lvl)}">'
            f'<td class="mono">{ip_esc}</td>'
            f'<td><span class="badge badge-{badge_cls}">{html_lib.escape(lvl)}</span></td>'
            f'<td class="num"><strong>{float(row["max_risk"]):.2f}</strong></td>'
            f'<td class="num">{float(row["avg_risk"]):.2f}</td>'
            f'<td class="num">{int(row["malicious_requests"])}/{int(row["count_requests"])}</td>'
            f'<td class="num">{float(row["rpm"]):.1f}</td>'
            f'<td class="mono">{status_esc}</td>'
            f'<td>{atk_esc}</td>'
            f'<td class="small">{owasp_esc}</td>'
            f'</tr>'
        )

    req_rows_html = []
    for _, row in enriched_df.iterrows():
        lvl = str(row["risk_level"])
        badge_cls = lvl.lower().replace(" ", "-")
        atk = str(row["attack_type"])
        meta = classes_cfg.get(atk, {})
        short_lbl = html_lib.escape(meta.get("short_label", atk))
        atk_color = html_lib.escape(meta.get("color", "#94a3b8"))
        uri_esc = html_lib.escape(str(row["uri"]))
        ip_esc = html_lib.escape(str(row["effective_ip"]))
        ts_esc = html_lib.escape(str(row["timestamp"]))
        method_esc = html_lib.escape(str(row["method"]))
        status_esc = html_lib.escape(str(row["status"]))
        ctx_esc = html_lib.escape(str(row["context_signals"]))
        mitre_esc = html_lib.escape(str(row["mitre_attack"]))
        conf_pct = round(float(row["model_confidence"]) * 100.0, 1)

        req_rows_html.append(
            f'<tr data-level="{html_lib.escape(lvl)}" data-attack="{html_lib.escape(atk)}">'
            f'<td class="mono small">{ts_esc}</td>'
            f'<td class="mono">{ip_esc}</td>'
            f'<td class="mono">{method_esc}</td>'
            f'<td class="mono">{status_esc}</td>'
            f'<td><span class="pill" style="border-color:{atk_color};color:{atk_color};">{short_lbl}</span></td>'
            f'<td class="num">{conf_pct:.1f}%</td>'
            f'<td class="num"><strong>{float(row["risk_score"]):.2f}</strong></td>'
            f'<td><span class="badge badge-{badge_cls}">{html_lib.escape(lvl)}</span></td>'
            f'<td class="mono uri-cell" title="{uri_esc}">{uri_esc}</td>'
            f'<td class="small">{mitre_esc}</td>'
            f'<td class="small muted">{ctx_esc}</td>'
            f'</tr>'
        )

    attack_options = ['<option value="ALL">All Attack Classes</option>']
    for atk_key in sorted(enriched_df["attack_type"].unique()):
        meta = classes_cfg.get(atk_key, {})
        label = html_lib.escape(meta.get("display_name", atk_key))
        attack_options.append(f'<option value="{html_lib.escape(atk_key)}">{label}</option>')

    block_ips_preview = ", ".join(
        entry["cidr"] for entry in blocklist_data.get("immediate_block_ips", [])
    ) or "None"

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Risk Radar — SOC WAF Threat Triage Report</title>
<style>
  :root {{
    --bg: #0b1120;
    --panel: #111827;
    --panel-alt: #1e293b;
    --border: #273549;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --high: #ef4444;
    --medium: #f59e0b;
    --low: #3b82f6;
    --very-low: #64748b;
    --none: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }}
  header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
    border-bottom: 1px solid var(--border);
    padding: 24px 32px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
  }}
  header h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: 0.4px; }}
  header .sub {{ color: var(--muted); font-size: 0.88rem; margin-top: 4px; }}
  .container {{ max-width: 1520px; margin: 0 auto; padding: 24px 32px 48px; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 20px;
  }}
  .kpi .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.6px; }}
  .kpi .value {{ font-size: 1.8rem; font-weight: 700; margin-top: 6px; }}
  .kpi.danger .value {{ color: var(--high); }}
  .kpi.warn .value {{ color: var(--medium); }}
  .kpi.ok .value {{ color: var(--none); }}
  .charts-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 20px;
    margin-bottom: 24px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px;
    margin-bottom: 24px;
  }}
  .card h2 {{ margin: 0 0 14px; font-size: 1.08rem; color: #e2e8f0; }}
  .bar-row {{ margin-bottom: 10px; }}
  .bar-meta {{ display: flex; justify-content: space-between; font-size: 0.84rem; margin-bottom: 4px; }}
  .bar-track {{ background: var(--panel-alt); border-radius: 6px; height: 8px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 6px; }}
  .mitigation-banner {{
    background: #172033;
    border: 1px solid #334155;
    border-left: 4px solid var(--high);
    border-radius: 8px;
    padding: 14px 18px;
    margin-bottom: 24px;
    font-size: 0.9rem;
  }}
  .controls {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 14px;
  }}
  input, select {{
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 0.88rem;
  }}
  input {{ min-width: 280px; flex: 1; }}
  .table-wrap {{ overflow-x: auto; max-height: 540px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ background: var(--panel-alt); position: sticky; top: 0; z-index: 2; font-weight: 600; color: #cbd5e1; }}
  tr:hover {{ background: rgba(56, 189, 248, 0.06); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .num {{ text-align: right; white-space: nowrap; }}
  .small {{ font-size: 0.78rem; }}
  .muted {{ color: var(--muted); }}
  .uri-cell {{ max-width: 380px; word-break: break-all; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
    text-transform: uppercase;
  }}
  .badge-high {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }}
  .badge-medium {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }}
  .badge-low {{ background: rgba(59, 130, 246, 0.18); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.4); }}
  .badge-very-low {{ background: rgba(100, 116, 139, 0.22); color: #cbd5e1; border: 1px solid rgba(100, 116, 139, 0.4); }}
  .badge-none {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .pill {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid;
    font-size: 0.75rem;
    font-weight: 600;
    white-space: nowrap;
  }}
</style>
</head>
<body>
<header>
  <div>
    <h1>RISK RADAR — WAF Threat Triage &amp; Incident Dashboard</h1>
    <div class="sub">OWASP Top 10:2025 &amp; MITRE ATT&amp;CK Enriched Telemetry | Generated {generated_utc}</div>
  </div>
  <div class="mono small muted">Peak Risk Score: {max_risk_overall:.2f} / 100</div>
</header>

<div class="container">
  <div class="kpi-grid">
    <div class="kpi"><div class="label">Total Requests Analyzed</div><div class="value">{total_reqs}</div></div>
    <div class="kpi danger"><div class="label">Malicious Requests</div><div class="value">{malicious_reqs}</div></div>
    <div class="kpi ok"><div class="label">Benign Requests</div><div class="value">{benign_reqs}</div></div>
    <div class="kpi"><div class="label">Unique Source IPs</div><div class="value">{unique_ips}</div></div>
    <div class="kpi danger"><div class="label">High-Risk IPs (&gt;75)</div><div class="value">{high_risk_ips}</div></div>
    <div class="kpi warn"><div class="label">Medium-Risk IPs (50–75)</div><div class="value">{medium_risk_ips}</div></div>
  </div>

  <div class="mitigation-banner">
    <strong>Immediate WAF Block Candidates ({len(blocklist_data.get('immediate_block_ips', []))}):</strong>
    <span class="mono">{html_lib.escape(block_ips_preview)}</span>
  </div>

  <div class="charts-grid">
    <div class="card">
      <h2>Detected Attack Vectors</h2>
      {''.join(vector_bars_html)}
    </div>
    <div class="card">
      <h2>OWASP Top 10:2025 Distribution</h2>
      {''.join(owasp_bars_html)}
    </div>
  </div>

  <div class="card">
    <h2>Source IP Risk Leaderboard</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Effective IP</th>
            <th>Risk Level</th>
            <th class="num">Max Risk</th>
            <th class="num">Avg Risk</th>
            <th class="num">Mal / Total</th>
            <th class="num">RPM</th>
            <th>HTTP Status</th>
            <th>Attack Vectors</th>
            <th>OWASP 2025</th>
          </tr>
        </thead>
        <tbody>
          {''.join(ip_rows_html)}
        </tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Request-Level Forensic Telemetry</h2>
    <div class="controls">
      <input type="text" id="searchInput" placeholder="Filter by IP, URI payload, MITRE technique, or context signal..." onkeyup="filterRequests()">
      <select id="levelFilter" onchange="filterRequests()">
        <option value="ALL">All Risk Levels</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
        <option value="Very Low">Very Low</option>
        <option value="None">None</option>
      </select>
      <select id="attackFilter" onchange="filterRequests()">
        {''.join(attack_options)}
      </select>
    </div>
    <div class="table-wrap">
      <table id="requestsTable">
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>IP</th>
            <th>Method</th>
            <th>Status</th>
            <th>Vector</th>
            <th class="num">Conf.</th>
            <th class="num">Risk</th>
            <th>Level</th>
            <th>URI / Payload</th>
            <th>MITRE ATT&amp;CK</th>
            <th>Context Signals</th>
          </tr>
        </thead>
        <tbody>
          {''.join(req_rows_html)}
        </tbody>
      </table>
    </div>
  </div>
</div>

<script>
function filterRequests() {{
  const query = document.getElementById('searchInput').value.toLowerCase();
  const level = document.getElementById('levelFilter').value;
  const attack = document.getElementById('attackFilter').value;
  const rows = document.querySelectorAll('#requestsTable tbody tr');
  rows.forEach(row => {{
    const rowLevel = row.getAttribute('data-level');
    const rowAttack = row.getAttribute('data-attack');
    const text = row.textContent.toLowerCase();
    const matchQuery = !query || text.includes(query);
    const matchLevel = level === 'ALL' || rowLevel === level;
    const matchAttack = attack === 'ALL' || rowAttack === attack;
    row.style.display = (matchQuery && matchLevel && matchAttack) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_doc, encoding="utf-8")
    return target