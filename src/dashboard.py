import html as html_lib
from datetime import datetime, timezone
from pathlib import Path

RISK_LEVEL_ORDER = {
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Very Low": 1,
    "None": 0,
}

SORT_ICON_SVG = (
    '<svg class="sort-svg" width="10" height="14" viewBox="0 0 10 14" aria-hidden="true">'
    '<path class="arrow-up" d="M5 1L9 5.5H1L5 1Z" />'
    '<path class="arrow-down" d="M5 13L1 8.5H9L5 13Z" />'
    "</svg>"
)


def _risk_row_class(level_raw):
    lvl = str(level_raw).strip().lower()
    if lvl == "high":
        return "row-high"
    if lvl == "medium":
        return "row-medium"
    if lvl == "low":
        return "row-low"
    if lvl == "very low":
        return "row-very-low"
    return "row-none"


def generate_html_dashboard(enriched_df, ip_summary_df, blocklist_data, taxonomy, output_path):
    classes_cfg = taxonomy.get("classes", {})
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total_reqs = int(len(enriched_df))
    unique_ips = int(len(ip_summary_df))

    if total_reqs > 0:
        avg_risk_score = float(enriched_df["risk_score"].mean())
        max_risk_score = float(enriched_df["risk_score"].max())
        min_risk_score = float(enriched_df["risk_score"].min())
    else:
        avg_risk_score = 0.0
        max_risk_score = 0.0
        min_risk_score = 0.0

    atk_counts = enriched_df["attack_type"].value_counts()
    per_attack_str = (
        ", ".join(f"{html_lib.escape(str(k))}: {int(v)}" for k, v in atk_counts.items())
        if len(atk_counts) > 0
        else "None"
    )

    top_ips_df = ip_summary_df.head(5)
    top_5_ips_str = (
        ", ".join(
            f"{html_lib.escape(str(r['ip']))} ({float(r['max_risk']):.2f})"
            for _, r in top_ips_df.iterrows()
        )
        if len(top_ips_df) > 0
        else "None"
    )

    legend_pills_html = []
    for atk_key, meta in classes_cfg.items():
        if atk_key == "benign":
            continue
        short_lbl = html_lib.escape(str(meta.get("short_label", atk_key)))
        disp_name = html_lib.escape(str(meta.get("display_name", atk_key)))
        bg_color = html_lib.escape(str(meta.get("color", "#3b82f6")))
        label_text = (
            disp_name
            if short_lbl.lower() == disp_name.lower()
            else f"{short_lbl}: {disp_name}"
        )
        legend_pills_html.append(
            f'<span class="legend-pill" style="background:{bg_color};">{label_text}</span>'
        )

    attack_options = ['<option value="ALL">All Attack Types</option>']
    for atk_key in sorted(enriched_df["attack_type"].unique()):
        meta = classes_cfg.get(atk_key, {})
        disp = meta.get("display_name", atk_key)
        attack_options.append(
            f'<option value="{html_lib.escape(str(atk_key))}">'
            f"{html_lib.escape(str(atk_key))} ({html_lib.escape(str(disp))})"
            f"</option>"
        )

    req_rows_html = []
    for _, row in enriched_df.iterrows():
        lvl = str(row["risk_level"])
        lvl_rank = RISK_LEVEL_ORDER.get(lvl, 0)
        row_cls = _risk_row_class(lvl)
        atk = str(row["attack_type"])
        ip_esc = html_lib.escape(str(row["effective_ip"]))
        ts_esc = html_lib.escape(str(row["timestamp"]))
        method_esc = html_lib.escape(str(row["method"]))
        status_raw = str(row["status"]).strip()
        status_esc = html_lib.escape(status_raw)
        status_num = int(status_raw) if status_raw.isdigit() else 0
        uri_esc = html_lib.escape(str(row["uri"]))
        atk_esc = html_lib.escape(atk)
        conf_val = float(row["model_confidence"])
        risk_val = float(row["risk_score"])
        owasp_esc = html_lib.escape(str(row["owasp_2025"]))
        mitre_esc = html_lib.escape(str(row["mitre_attack"]))
        ctx_esc = html_lib.escape(str(row["context_signals"]))

        req_rows_html.append(
            f'<tr class="{row_cls}" '
            f'data-attack="{atk_esc}" '
            f'data-level="{html_lib.escape(lvl)}" '
            f'data-score="{risk_val}">'
            f'<td class="mono small">{ts_esc}</td>'
            f'<td class="mono"><strong>{ip_esc}</strong></td>'
            f'<td class="mono">{method_esc}</td>'
            f'<td class="mono num" data-sort-val="{status_num}">{status_esc}</td>'
            f'<td class="mono uri-cell" title="{uri_esc}"><strong>{uri_esc}</strong></td>'
            f'<td class="mono"><strong>{atk_esc}</strong></td>'
            f'<td class="mono num" data-sort-val="{conf_val}">{conf_val:.4f}</td>'
            f'<td class="mono num" data-sort-val="{risk_val}"><strong>{risk_val:.2f}</strong></td>'
            f'<td data-sort-val="{lvl_rank}"><strong>{html_lib.escape(lvl)}</strong></td>'
            f'<td class="small">{owasp_esc}</td>'
            f'<td class="small">{mitre_esc}</td>'
            f'<td class="small">{ctx_esc}</td>'
            f"</tr>"
        )

    has_isp_col = any(
        c in ip_summary_df.columns and ip_summary_df[c].astype(str).str.strip().ne("").any()
        for c in ("src_isp", "src_country", "isp_country", "isp", "country")
    )

    extra_ip_header = (
        f'<th data-type="text">isp_country {SORT_ICON_SVG}</th>' if has_isp_col else ""
    )

    ip_rows_html = []
    for _, row in ip_summary_df.iterrows():
        lvl = str(row["risk_level"])
        lvl_rank = RISK_LEVEL_ORDER.get(lvl, 0)
        row_cls = _risk_row_class(lvl)
        ip_esc = html_lib.escape(str(row["ip"]))
        max_risk_val = float(row["max_risk"])
        avg_risk_val = float(row["avg_risk"])
        tot_reqs_val = int(row["count_requests"])
        mal_reqs_val = int(row["malicious_requests"])
        rpm_val = float(row["rpm"])
        status_esc = html_lib.escape(str(row["status_codes"]))
        atk_esc = html_lib.escape(str(row["attack_types"]))
        owasp_esc = html_lib.escape(str(row["owasp_categories"]))
        mitre_esc = html_lib.escape(str(row["mitre_techniques"]))

        extra_ip_cell = ""
        if has_isp_col:
            isp_part = str(
                row.get("src_isp") or row.get("isp_country") or row.get("isp") or ""
            ).strip()
            country_part = str(row.get("src_country") or row.get("country") or "").strip()
            isp_val = " / ".join(p for p in (isp_part, country_part) if p) or "N/A"
            extra_ip_cell = f'<td class="small">{html_lib.escape(isp_val)}</td>'

        ip_rows_html.append(
            f'<tr class="{row_cls}" data-level="{html_lib.escape(lvl)}">'
            f'<td class="mono"><strong>{ip_esc}</strong></td>'
            f'<td data-sort-val="{lvl_rank}"><strong>{html_lib.escape(lvl)}</strong></td>'
            f'<td class="mono num" data-sort-val="{max_risk_val}"><strong>{max_risk_val:.2f}</strong></td>'
            f'<td class="mono num" data-sort-val="{avg_risk_val}">{avg_risk_val:.3f}</td>'
            f'<td class="mono num" data-sort-val="{tot_reqs_val}">{tot_reqs_val}</td>'
            f'<td class="mono num" data-sort-val="{mal_reqs_val}">{mal_reqs_val}</td>'
            f'<td class="mono num" data-sort-val="{rpm_val}">{rpm_val:.1f}</td>'
            f"{extra_ip_cell}"
            f'<td class="mono small">{status_esc}</td>'
            f"<td>{atk_esc}</td>"
            f'<td class="small">{owasp_esc}</td>'
            f'<td class="small">{mitre_esc}</td>'
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Risk Radar — Web Attack Risk Report</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #111622;
    --panel-alt: #182030;
    --border: #232d42;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --cyan: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 22px 28px 48px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }}
  .page-header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 14px;
  }}
  h1 {{
    margin: 0;
    font-size: 1.6rem;
    color: var(--cyan);
    letter-spacing: 0.3px;
  }}
  .meta-utc {{
    color: var(--muted);
    font-size: 0.82rem;
  }}
  .legend-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 22px;
  }}
  .legend-pill {{
    display: inline-block;
    padding: 4px 10px;
    border-radius: 5px;
    font-size: 0.76rem;
    font-weight: 700;
    color: #ffffff;
    text-shadow: 0 1px 1px rgba(0, 0, 0, 0.45);
    letter-spacing: 0.2px;
  }}
  h2 {{
    margin: 24px 0 12px;
    font-size: 1.2rem;
    color: var(--cyan);
  }}
  .stats-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px 20px;
    margin-bottom: 26px;
  }}
  .stats-line {{
    margin: 6px 0;
    font-size: 0.9rem;
    color: #e2e8f0;
  }}
  .stats-line strong {{
    color: #ffffff;
  }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }}
  input, select, button {{
    background: #161d2b;
    color: var(--text);
    border: 1px solid #2e3a52;
    border-radius: 5px;
    padding: 6px 10px;
    font-size: 0.82rem;
  }}
  input[type="text"] {{
    width: 240px;
  }}
  input[type="number"] {{
    width: 95px;
  }}
  button.action-btn {{
    background: #e2e8f0;
    color: #0f172a;
    border-color: #cbd5e1;
    font-weight: 600;
    cursor: pointer;
  }}
  button.action-btn:hover {{
    background: #ffffff;
  }}
  button.page-btn {{
    cursor: pointer;
    font-weight: 600;
  }}
  button.page-btn:disabled {{
    opacity: 0.4;
    cursor: not-allowed;
  }}
  .table-wrap {{
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--panel);
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.83rem;
  }}
  th, td {{
    padding: 8px 12px;
    border-bottom: 1px solid rgba(15, 23, 42, 0.35);
    text-align: left;
    vertical-align: middle;
  }}
  th {{
    background: #131926;
    color: var(--cyan);
    font-weight: 700;
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
    position: sticky;
    top: 0;
    z-index: 2;
  }}
  th:hover {{
    background: #1c2538;
  }}
  .sort-svg {{
    display: inline-block;
    vertical-align: middle;
    margin-left: 5px;
  }}
  .sort-svg .arrow-up,
  .sort-svg .arrow-down {{
    fill: #94a3b8;
    opacity: 0.35;
    transition: opacity 0.15s, fill 0.15s;
  }}
  th:hover .sort-svg .arrow-up,
  th:hover .sort-svg .arrow-down {{
    opacity: 0.7;
  }}
  th.sorted-asc .sort-svg .arrow-up {{
    fill: #ffffff;
    opacity: 1;
  }}
  th.sorted-asc .sort-svg .arrow-down {{
    opacity: 0.18;
  }}
  th.sorted-desc .sort-svg .arrow-down {{
    fill: #ffffff;
    opacity: 1;
  }}
  th.sorted-desc .sort-svg .arrow-up {{
    opacity: 0.18;
  }}

  /* Full-row severity color coding matching report palette */
  tr.row-high {{
    background: #dc4c4c;
    color: #ffffff;
  }}
  tr.row-high:hover {{
    background: #e55b5b;
  }}
  tr.row-medium {{
    background: #e89b3c;
    color: #0f172a;
  }}
  tr.row-medium:hover {{
    background: #f0a74b;
  }}
  tr.row-low {{
    background: #e5de5c;
    color: #0f172a;
  }}
  tr.row-low:hover {{
    background: #eee76d;
  }}
  tr.row-very-low {{
    background: #334155;
    color: #f1f5f9;
  }}
  tr.row-very-low:hover {{
    background: #3e4f66;
  }}
  tr.row-none {{
    background: #141c2b;
    color: #cbd5e1;
  }}
  tr.row-none:hover {{
    background: #1b2538;
  }}

  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .num {{
    text-align: right;
    white-space: nowrap;
  }}
  .small {{
    font-size: 0.78rem;
  }}
  .uri-cell {{
    max-width: 420px;
    word-break: break-all;
  }}
  .pager {{
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: 10px;
    font-size: 0.82rem;
    color: #cbd5e1;
  }}
</style>
</head>
<body>

<div class="page-header">
  <h1>Web Attack Risk Report</h1>
  <span class="meta-utc mono">Risk Radar &middot; Generated {generated_utc}</span>
</div>

<div class="legend-bar">
  {''.join(legend_pills_html)}
</div>

<h2>Statistics</h2>
<div class="stats-card">
  <div class="stats-line"><strong>Total Requests:</strong> {total_reqs}</div>
  <div class="stats-line"><strong>Unique IPs:</strong> {unique_ips}</div>
  <div class="stats-line"><strong>Average Risk Score:</strong> {avg_risk_score:.2f}</div>
  <div class="stats-line"><strong>Max Risk Score:</strong> {max_risk_score:.2f}</div>
  <div class="stats-line"><strong>Min Risk Score:</strong> {min_risk_score:.2f}</div>
  <div class="stats-line"><strong>Requests per Attack Type:</strong> {per_attack_str}</div>
  <div class="stats-line"><strong>Top 5 Risky IPs:</strong> {top_5_ips_str}</div>
</div>

<h2>Top Suspicious Requests</h2>
<div class="toolbar">
  <input type="text" id="reqSearch" placeholder="Search..." onkeyup="applyReqFilters()">
  <select id="reqPageSize" onchange="applyReqFilters()">
    <option value="50">50</option>
    <option value="100">100</option>
    <option value="500" selected>500</option>
    <option value="ALL">All</option>
  </select>
  <button class="action-btn" onclick="exportTableCsv('requestsTable', 'risk_radar_requests.csv')">Export Filtered</button>
  <select id="reqAttackFilter" onchange="applyReqFilters()">
    {''.join(attack_options)}
  </select>
  <select id="reqRiskFilter" onchange="applyReqFilters()">
    <option value="ALL">Risk Filter</option>
    <option value="High">High</option>
    <option value="Medium">Medium</option>
    <option value="Low">Low</option>
    <option value="Very Low">Very Low</option>
    <option value="None">None</option>
  </select>
  <input type="number" id="reqMinScore" placeholder="Score" min="0" max="100" step="1" oninput="applyReqFilters()">
  <button class="action-btn" onclick="clearReqFilters()">Clear Filters</button>
</div>

<div class="table-wrap">
  <table id="requestsTable" class="sortable">
    <thead>
      <tr>
        <th data-type="text">timestamp {SORT_ICON_SVG}</th>
        <th data-type="text">ip {SORT_ICON_SVG}</th>
        <th data-type="text">method {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">status {SORT_ICON_SVG}</th>
        <th data-type="text">uri {SORT_ICON_SVG}</th>
        <th data-type="text">attack_type {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">model_confidence {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">risk_score {SORT_ICON_SVG}</th>
        <th data-type="num">risk_level {SORT_ICON_SVG}</th>
        <th data-type="text">owasp_2025 {SORT_ICON_SVG}</th>
        <th data-type="text">mitre_attack {SORT_ICON_SVG}</th>
        <th data-type="text">context_signals {SORT_ICON_SVG}</th>
      </tr>
    </thead>
    <tbody>
      {''.join(req_rows_html)}
    </tbody>
  </table>
</div>
<div class="pager">
  <button class="page-btn" id="reqPrevBtn" onclick="changeReqPage(-1)">Prev</button>
  <span id="reqPageInfo">Page 1 / 1</span>
  <button class="page-btn" id="reqNextBtn" onclick="changeReqPage(1)">Next</button>
</div>

<h2>Risk by IP</h2>
<div class="toolbar">
  <input type="text" id="ipSearch" placeholder="Search..." onkeyup="applyIpFilters()">
  <select id="ipPageSize" onchange="applyIpFilters()">
    <option value="50">50</option>
    <option value="100">100</option>
    <option value="500" selected>500</option>
    <option value="ALL">All</option>
  </select>
  <button class="action-btn" onclick="exportTableCsv('ipTable', 'risk_radar_ips.csv')">Export Filtered</button>
  <select id="ipRiskFilter" onchange="applyIpFilters()">
    <option value="ALL">Risk Filter</option>
    <option value="High">High</option>
    <option value="Medium">Medium</option>
    <option value="Low">Low</option>
    <option value="Very Low">Very Low</option>
    <option value="None">None</option>
  </select>
</div>

<div class="table-wrap">
  <table id="ipTable" class="sortable">
    <thead>
      <tr>
        <th data-type="text">ip {SORT_ICON_SVG}</th>
        <th data-type="num">risk_level {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">max_risk {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">avg_risk {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">count_requests {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">malicious_requests {SORT_ICON_SVG}</th>
        <th class="num" data-type="num">rpm {SORT_ICON_SVG}</th>
        {extra_ip_header}
        <th data-type="text">status_codes {SORT_ICON_SVG}</th>
        <th data-type="text">attack_types {SORT_ICON_SVG}</th>
        <th data-type="text">owasp_categories {SORT_ICON_SVG}</th>
        <th data-type="text">mitre_techniques {SORT_ICON_SVG}</th>
      </tr>
    </thead>
    <tbody>
      {''.join(ip_rows_html)}
    </tbody>
  </table>
</div>
<div class="pager">
  <button class="page-btn" id="ipPrevBtn" onclick="changeIpPage(-1)">Prev</button>
  <span id="ipPageInfo">Page 1 / 1</span>
  <button class="page-btn" id="ipNextBtn" onclick="changeIpPage(1)">Next</button>
</div>

<script>
const tableState = {{
  requestsTable: {{ page: 1, matchedRows: [] }},
  ipTable: {{ page: 1, matchedRows: [] }}
}};

function renderPagination(tableId, pageSizeId, prevBtnId, nextBtnId, pageInfoId) {{
  const tbody = document.querySelector(`#${{tableId}} tbody`);
  const allRows = Array.from(tbody.querySelectorAll('tr'));
  const state = tableState[tableId];
  const pageSizeVal = document.getElementById(pageSizeId).value;
  const matched = state.matchedRows;
  const totalMatched = matched.length;
  const pageSize = pageSizeVal === 'ALL' ? Math.max(totalMatched, 1) : parseInt(pageSizeVal, 10);
  const totalPages = Math.max(Math.ceil(totalMatched / pageSize), 1);

  if (state.page > totalPages) state.page = totalPages;
  if (state.page < 1) state.page = 1;

  const startIdx = (state.page - 1) * pageSize;
  const endIdx = startIdx + pageSize;
  const visibleSet = new Set(matched.slice(startIdx, endIdx));

  allRows.forEach(r => {{
    r.style.display = visibleSet.has(r) ? '' : 'none';
  }});

  document.getElementById(pageInfoId).textContent = `Page ${{state.page}} / ${{totalPages}} (${{totalMatched}} rows)`;
  document.getElementById(prevBtnId).disabled = state.page <= 1;
  document.getElementById(nextBtnId).disabled = state.page >= totalPages;
}}

function applyReqFilters(resetPage = true) {{
  const query = document.getElementById('reqSearch').value.toLowerCase();
  const atk = document.getElementById('reqAttackFilter').value;
  const lvl = document.getElementById('reqRiskFilter').value;
  const minScoreRaw = document.getElementById('reqMinScore').value.trim();
  const minScore = minScoreRaw === '' ? null : parseFloat(minScoreRaw);

  const rows = Array.from(document.querySelectorAll('#requestsTable tbody tr'));
  tableState.requestsTable.matchedRows = rows.filter(row => {{
    const text = row.textContent.toLowerCase();
    const rowAtk = row.getAttribute('data-attack');
    const rowLvl = row.getAttribute('data-level');
    const rowScore = parseFloat(row.getAttribute('data-score') || '0');

    const matchQuery = !query || text.includes(query);
    const matchAtk = atk === 'ALL' || rowAtk === atk;
    const matchLvl = lvl === 'ALL' || rowLvl === lvl;
    const matchScore = minScore === null || Number.isNaN(minScore) || rowScore >= minScore;
    return matchQuery && matchAtk && matchLvl && matchScore;
  }});

  if (resetPage) tableState.requestsTable.page = 1;
  renderPagination('requestsTable', 'reqPageSize', 'reqPrevBtn', 'reqNextBtn', 'reqPageInfo');
}}

function clearReqFilters() {{
  document.getElementById('reqSearch').value = '';
  document.getElementById('reqAttackFilter').value = 'ALL';
  document.getElementById('reqRiskFilter').value = 'ALL';
  document.getElementById('reqMinScore').value = '';
  applyReqFilters(true);
}}

function changeReqPage(delta) {{
  tableState.requestsTable.page += delta;
  renderPagination('requestsTable', 'reqPageSize', 'reqPrevBtn', 'reqNextBtn', 'reqPageInfo');
}}

function applyIpFilters(resetPage = true) {{
  const query = document.getElementById('ipSearch').value.toLowerCase();
  const lvl = document.getElementById('ipRiskFilter').value;
  const rows = Array.from(document.querySelectorAll('#ipTable tbody tr'));

  tableState.ipTable.matchedRows = rows.filter(row => {{
    const text = row.textContent.toLowerCase();
    const rowLvl = row.getAttribute('data-level');
    const matchQuery = !query || text.includes(query);
    const matchLvl = lvl === 'ALL' || rowLvl === lvl;
    return matchQuery && matchLvl;
  }});

  if (resetPage) tableState.ipTable.page = 1;
  renderPagination('ipTable', 'ipPageSize', 'ipPrevBtn', 'ipNextBtn', 'ipPageInfo');
}}

function changeIpPage(delta) {{
  tableState.ipTable.page += delta;
  renderPagination('ipTable', 'ipPageSize', 'ipPrevBtn', 'ipNextBtn', 'ipPageInfo');
}}

function exportTableCsv(tableId, filename) {{
  const table = document.getElementById(tableId);
  const headers = Array.from(table.querySelectorAll('thead th')).map(th => th.textContent.trim());
  const rows = tableState[tableId].matchedRows;

  const escapeCsv = val => `"${{String(val).replace(/"/g, '""')}}"`;
  const lines = [headers.map(escapeCsv).join(',')];

  rows.forEach(tr => {{
    const cells = Array.from(tr.cells).map(td => escapeCsv(td.textContent.trim()));
    lines.push(cells.join(','));
  }});

  const blob = new Blob([lines.join('\\n')], {{ type: 'text/csv;charset=utf-8;' }});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}}

function getCellSortValue(row, colIndex, sortType) {{
  const cell = row.cells[colIndex];
  if (!cell) return '';
  if (cell.hasAttribute('data-sort-val')) {{
    const num = parseFloat(cell.getAttribute('data-sort-val'));
    return Number.isNaN(num) ? 0 : num;
  }}
  const raw = cell.textContent.trim();
  if (sortType === 'num') {{
    const parsed = parseFloat(raw.replace(/[^0-9.-]/g, ''));
    return Number.isNaN(parsed) ? 0 : parsed;
  }}
  return raw.toLowerCase();
}}

document.querySelectorAll('table.sortable').forEach(table => {{
  const headers = table.querySelectorAll('thead th');
  headers.forEach((th, colIndex) => {{
    th.addEventListener('click', () => {{
      const tbody = table.querySelector('tbody');
      const rows = Array.from(tbody.querySelectorAll('tr'));
      const sortType = th.getAttribute('data-type') || 'text';
      const nextAsc = !th.classList.contains('sorted-asc');

      headers.forEach(h => h.classList.remove('sorted-asc', 'sorted-desc'));
      th.classList.add(nextAsc ? 'sorted-asc' : 'sorted-desc');

      rows.sort((a, b) => {{
        const valA = getCellSortValue(a, colIndex, sortType);
        const valB = getCellSortValue(b, colIndex, sortType);
        if (typeof valA === 'number' && typeof valB === 'number') {{
          return nextAsc ? valA - valB : valB - valA;
        }}
        return nextAsc
          ? String(valA).localeCompare(String(valB))
          : String(valB).localeCompare(String(valA));
      }});

      rows.forEach(r => tbody.appendChild(r));

      if (table.id === 'requestsTable') applyReqFilters(false);
      if (table.id === 'ipTable') applyIpFilters(false);
    }});
  }});
}});

applyReqFilters(true);
applyIpFilters(true);
</script>
</body>
</html>
"""

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_doc, encoding="utf-8")
    return target