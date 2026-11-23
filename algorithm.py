import pandas as pd
import numpy as np
import re
import html

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder
from tabulate import tabulate

# =============================
# Utils
# =============================

def normalize_payload(text):
    text = text.lower()
    text = re.sub(r'\s+', ' ', text)
    return text

def payload_complexity(payload):
    score = 1.0

    if re.search(r'%[0-9a-f]{2}', payload):
        score += 0.15
    if re.search(r'\|\||&&|;', payload):
        score += 0.25
    if re.search(r'curl|wget|http://|https://', payload):
        score += 0.40
    if len(payload) > 300:
        score += 0.1

    return min(score, 2.0)

# =============================
# Load corpus
# =============================

rows = []

with open("corpus/attack_corpus.csv", encoding="utf-8") as f:
    for line in f:
        line = line.strip()

        if not line or line.startswith("payload"):
            continue

        parts = line.split(",")

        if len(parts) < 3:
            continue

        payload = ",".join(parts[:-2]).strip()
        attack_type = parts[-2].strip()
        base_severity = float(parts[-1].strip())

        rows.append({
            "payload": payload,
            "attack_type": attack_type,
            "base_severity": base_severity
        })

corpus = pd.DataFrame(rows)
corpus["payload"] = corpus["payload"].apply(normalize_payload)

label_encoder = LabelEncoder()
y = label_encoder.fit_transform(corpus["attack_type"])

severity_map = (
    corpus
    .drop_duplicates("attack_type")
    .set_index("attack_type")["base_severity"]
    .to_dict()
)

# =============================
# Model
# =============================

model = Pipeline([
    ("tfidf", TfidfVectorizer(
        ngram_range=(2,5),
        analyzer="char",
        min_df=1
    )),
    ("clf", LogisticRegression(
        max_iter=250,
    ))
])

model.fit(corpus["payload"], y)

# =============================
# Load logs
# =============================

log_rows = []
logs = pd.read_csv(
    "input/requests.csv",
    usecols=["ip", "uri"],
    dtype=str
)

logs["payload"] = logs["uri"].fillna("").apply(normalize_payload)

# =============================
# Predict
# =============================

probs = model.predict_proba(logs["payload"])
pred_idx = probs.argmax(axis=1)
confidence = probs.max(axis=1)

logs["attack_type"] = label_encoder.inverse_transform(pred_idx)
logs["model_confidence"] = confidence

# =============================
# Risk scoring
# =============================

ip_counts = logs["ip"].value_counts().to_dict()

def compute_risk(row):

    attack_multiplier = {
        "rce": 1.3,
        "xss_advanced": 1.1,
        "lfi": 1.15,
        "security_misconfig": 0.8
    }

    if row["attack_type"] == "benign" and row["model_confidence"] > 0.7:
        return 0.0

    base = severity_map.get(row["attack_type"], 0.3)
    multiplier = attack_multiplier.get(row["attack_type"], 1.0)
    complexity = payload_complexity(row["payload"])

    ip_factor = 1.0
    if ip_counts[row["ip"]] > 50:
        ip_factor += 0.3
    elif ip_counts[row["ip"]] > 10:
        ip_factor += 0.15

    confidence_factor = 0.6 + 0.4 * row["model_confidence"]

    risk = (
        base
        * multiplier
        * complexity
        * ip_factor
        * confidence_factor
    )

    return min(round(risk * 100, 2), 100.0)

logs["risk_score"] = logs.apply(compute_risk, axis=1)
logs.sort_values("risk_score", ascending=False, inplace=True)

# =============================
# Output
# =============================

logs.sort_values("risk_score", ascending=False, inplace=True)
logs.to_csv("output/requests_enriched.csv", index=False)

def color_risk(r):
    if r > 75:
        return f"\033[91m{r}\033[0m"
    elif r > 50:
        return f"\033[93m{r}\033[0m"
    elif r > 25:
        return f"\033[93m{r}\033[0m"
    elif r > 10:
        return f"\033[93m{r}\033[0m"
    else:
        return f"{r}"  # normal

display_df = logs[["ip", "uri", "attack_type", "model_confidence", "risk_score"]].head(2500).copy()
display_df["risk_score"] = display_df["risk_score"].apply(color_risk)

print("""
LEGEND
------

\033[91mRCE\033[0m    : Remote Code Execution
\033[95mSQLi\033[0m   : SQL Injection
\033[93mLFI\033[0m    : Local File Inclusion
\033[94mSSRF\033[0m   : Server-Side Request Forgery
\033[96mXSS\033[0m    : Cross-Site Scripting
\033[92mMISCFG\033[0m : Security Misconfiguration
\033[90mBENIGN\033[0m : Benign / Legitimate traffic
\033[97mSSTI\033[0m : Server-Side Template Injection
""")

#print(tabulate(display_df, headers='keys', tablefmt='fancy_grid', showindex=False))

# Sorted by IP risk score
ip_risk = (
    logs.groupby("ip")
    .agg(
        max_risk=("risk_score", "max"),
        avg_risk=("risk_score", "mean"),
        count_requests=("uri", "count")
    )
    .sort_values("max_risk", ascending=False)
    .reset_index()
)
#print("\n=== Risk por IP ===")
ip_risk_colored = ip_risk.copy()
ip_risk_colored["max_risk"] = ip_risk_colored["max_risk"].apply(color_risk)
ip_risk_colored["avg_risk"] = ip_risk_colored["avg_risk"].apply(color_risk)
#print(tabulate(ip_risk_colored, headers="keys", tablefmt="fancy_grid", showindex=False))

ip_risk.to_csv("output/risk_by_ip.csv", index=False)

print("Find all data processed on -> \033[95moutput/requests_enriched.csv\033[0m")
print("Find data filtered by IP based on risk -> \033[96moutput/risk_by_ip.csv\033[0m")

# =============================
# Helpers
# =============================

def escape_df(df, cols):
    for c in cols:
        df[c] = (
            df[c]
            .astype(str)
            .apply(lambda v: html.escape(v))
            .apply(lambda v: v.encode("ascii", "xmlcharrefreplace").decode("ascii"))
        )
    return df

def risk_class(r):
    if r > 75:
        return "risk-high"
    elif r > 50:
        return "risk-med"
    elif r > 25:
        return "risk-low"
    elif r > 10:
        return "risk-very-low"
    return "risk-none"

def df_to_html_with_class(df, score_col="risk_score"):
    html_rows = []
    for _, row in df.iterrows():
        cls = risk_class(row[score_col])
        html_row = f"<tr class='{cls}'>"
        for col, val in row.drop(labels=["risk_class"], errors="ignore").items():
            cell_class = "uri-cell" if col == "uri" else ""
            html_row += f"<td class='{cell_class}' title='{html.escape(str(val))}'>{html.escape(str(val)).encode('ascii', 'xmlcharrefreplace').decode('ascii')}</td>"
        html_row += "</tr>"
        html_rows.append(html_row)

    headers = "".join([f"<th>{col}</th>" for col in df.columns if col != "risk_class"])
    table_html = f"<table id='topTable'><thead><tr>{headers}</tr></thead><tbody>"
    table_html += "\n".join(html_rows)
    table_html += "</tbody></table>"
    return table_html

def df_to_html_with_class_ip(df, score_col="risk_score"):
    """Generate HTML row by row"""
    html_rows = []
    for _, row in df.iterrows():
        cls = risk_class(row[score_col])
        html_row = f"<tr class='{cls}'>"
        for val in row.drop(labels=["risk_class"], errors="ignore"):
            html_row += f"<td>{html.escape(str(val)).encode('ascii', 'xmlcharrefreplace').decode('ascii')}</td>"
        html_row += "</tr>"
        html_rows.append(html_row)

    headers = "".join([f"<th>{col}</th>" for col in df.columns if col != "risk_class"])
    table_html = f"<table id='ipTable'><thead><tr>{headers}</tr></thead><tbody>"
    table_html += "\n".join(html_rows)
    table_html += "</tbody></table>"
    return table_html
# =============================
# Prepare Top Requests
# =============================

top_df = logs.sort_values("risk_score", ascending=False)[
    ["ip", "uri", "attack_type", "model_confidence", "risk_score"]
].head(2500).copy()

top_df = escape_df(top_df, ["ip", "uri", "attack_type"])
top_df["risk_class"] = top_df["risk_score"].apply(risk_class)
top_df["model_confidence"] = top_df["model_confidence"].round(4)
top_df["risk_score"] = top_df["risk_score"].round(2)
top_html = df_to_html_with_class(top_df)

# =============================
# Prepare Risk by IP
# =============================

ip_df = ip_risk.copy()
ip_df = escape_df(ip_df, ["ip"])
ip_df["risk_class"] = ip_df["max_risk"].apply(risk_class)
ip_df["max_risk"] = ip_df["max_risk"].round(2)
ip_df["avg_risk"] = ip_df["avg_risk"].round(3)
ip_html = df_to_html_with_class_ip(ip_df, score_col="max_risk")

# =============================
# Statistics
# =============================

total_requests = len(logs)
unique_ips = logs['ip'].nunique()
attack_counts = logs['attack_type'].value_counts()
avg_risk = logs['risk_score'].mean()
max_risk = logs['risk_score'].max()
min_risk = logs['risk_score'].min()
top_ips = logs.groupby('ip')['risk_score'].max().sort_values(ascending=False).head(5)

# =============================
# HTML Report
# =============================

stats_html = f"""
<div style="margin-bottom:20px; padding:10px; background-color:#1e1e1e; border-radius:8px;">
    <p><strong>Total Requests:</strong> {total_requests}</p>
    <p><strong>Unique IPs:</strong> {unique_ips}</p>
    <p><strong>Average Risk Score:</strong> {avg_risk:.2f}</p>
    <p><strong>Max Risk Score:</strong> {max_risk:.2f}</p>
    <p><strong>Min Risk Score:</strong> {min_risk:.2f}</p>
    <p><strong>Requests per Attack Type:</strong> {', '.join(f"{atk}: {cnt}" for atk, cnt in attack_counts.items())}</p>
    <p><strong>Top 5 Risky IPs:</strong> {', '.join(f"{ip} ({score})" for ip, score in top_ips.items())}</p>
</div>
"""

html_report = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy"
      content="
        default-src 'none';
        script-src 'unsafe-inline';
        style-src 'self' 'unsafe-inline';
        img-src 'self' data:;
        font-src 'self';
        base-uri 'none';
        form-action 'none';
        frame-ancestors 'none';
      ">
<title>Web Attack Risk Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background-color: #0f1117;
    color: #e6e6e6;
    padding: 20px;
}}
.search-box {{
    width: 300px;
    padding: 6px;
    margin-bottom: 15px;
    background-color: #1e1e1e;
    border: 1px solid #333;
    color: #fff;
    border-radius: 4px;
}}
.hidden-row {{
    display: none !important;
}}
td.uri-cell {{
    max-width: 300px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    text-align: left;
}}

h1, h2 {{ color: #9cdcfe; }}
table {{ width: 100%; border-collapse: collapse; margin-bottom: 40px; }}
th {{ background-color: #1e1e1e; color: #9cdcfe; padding: 8px; text-align: center; border-bottom: 1px solid #000000; cursor: pointer; }}
td {{ padding: 6px; text-align: center; vertical-align: middle; background-color: #161616; border-bottom: 1px solid #000000; }}
tr:nth-child(even) td {{ background-color: #1a1a1a; }}

.risk-high td {{ background-color: #FF6161 !important; color: #ffffff; font-weight: bold; }}
.risk-med td {{ background-color: #FFB957 !important; color: #000000; font-weight: bold; }}
.risk-low td {{ background-color: #FFF470 !important; color: #000000; }}
.risk-very-low td {{ background-color: #FFFFA8 !important; color: #000000; }}
.legend span {{
    display: inline-block; padding: 6px 10px; margin-right: 10px; border-radius: 4px; font-weight: bold;
}}
.footer {{ color: #777; font-size: 12px; margin-top: 40px; }}
</style>
</head>
<body>

<h1>🚨 Web Attack Risk Report</h1>

<div class="legend">
    <span style="background:#d9534f;">RCE: Remote Code Execution</span>
    <span style="background:#c77dff;">SQLi: SQL Injection</span>
    <span style="background:#f0ad4e;color:black;">LFI: Local File Inclusion</span>
    <span style="background:#5bc0de;">SSRF: Server-Side Request Forgery</span>
    <span style="background:#5cb85c;">XSS: Cross-site scripting </span>
    <span style="background:#777;">MISCFG: Security Misconfiguration</span>
    <span style="background:#4024FF;">Server-Side Template Injection</span>
</div>

<h2>Statistics</h2>
{stats_html}

<h2> Top Suspicious Requests</h2>
<input type="text" id="searchTop" placeholder="Search..." class="search-box">
<select id="topRowsPerPage" style="margin-left:10px;">
    <option value="10">10</option>
    <option value="25">25</option>
    <option value="50">50</option>
    <option value="100">100</option>
    <option value="250">250</option>
    <option value="500" selected >500</option>
    <option value="1000">1000</option>
    <option value="2500">2500</option>
    <option value="5000">5000</option>
    <option value="10000">10000</option>
</select>
<button onclick="downloadTableAsExcel('topTable')">📥 Export Filtered</button>
<select id="filterAttackType" style="margin-left:10px;">
    <option value="">All Attack Types</option>
    <option value="RCE">RCE</option>
    <option value="SQL">SQLi</option>
    <option value="LFI">LFI</option>
    <option value="SSRF">SSRF</option>
    <option value="XSS">XSS</option>
    <option value="security_misconfig">MISCFG</option>
    <option value="ssti">SSTI</option>
    <option value="benign">Benign</option>
</select>

<select id="riskOperator" style="margin-left:10px;">
    <option value="">Risk Filter</option>
    <option value=">">></option>
    <option value="<"><</option>
    <option value=">=">>=</option>
    <option value="<="><=</option>
    <option value="=">=</option>
</select>

<input type="number" id="riskValue" placeholder="Score"
       style="width:90px;margin-left:5px;">

<button onclick="clearTopFilters()" style="margin-left:10px;">
    Clear Filters
</button>

<div id="topTableContainer">
    {top_html}
    <div id="topPagination" style="margin-top:10px;"></div>
</div>

<h2> Risk by IP</h2>
<input type="text" id="searchIP" placeholder="Search..." class="search-box">
<select id="ipRowsPerPage" style="margin-left:10px;">
    <option value="10">10</option>
    <option value="25">25</option>
    <option value="50">50</option>
    <option value="100">100</option>
    <option value="250">250</option>
    <option value="500" selected>500</option>
    <option value="1000">1000</option>
    <option value="2500">2500</option>
    <option value="5000">5000</option>
    <option value="10000">10000</option>
</select>
<button onclick="downloadTableAsExcel('ipTable')">📥 Export Filtered</button>

<div id="ipTableContainer">
    {ip_html}
    <div id="ipPagination" style="margin-top:10px;"></div>
</div>

<div class="footer">
Generated automatically 📄 Created by ...
</div>

<script>
function makeSortableAndSearchable(tableId, searchId) {{
    const table = document.getElementById(tableId);
    const input = document.getElementById(searchId);

    // Sorting
    table.querySelectorAll("th").forEach((header, colIndex) => {{
        header.addEventListener("click", () => {{
            const tbody = table.querySelector("tbody");
            const rows = Array.from(tbody.querySelectorAll("tr"));
            const asc = header.classList.toggle("asc");
            header.classList.toggle("desc", !asc);

            rows.sort((a, b) => {{
                const A = a.children[colIndex].innerText.trim();
                const B = b.children[colIndex].innerText.trim();
                const numA = parseFloat(A);
                const numB = parseFloat(B);
                if (!isNaN(numA) && !isNaN(numB)) return asc ? numA - numB : numB - numA;
                return asc ? A.localeCompare(B) : B.localeCompare(A);
            }});


            rows.forEach(row => tbody.appendChild(row));
        }});
    }});


    // Search
    input.addEventListener("keyup", () => {{
        const filter = input.value.toLowerCase();
        table.querySelectorAll("tbody tr").forEach(row => {{
            row.classList.toggle("hidden-row", !row.innerText.toLowerCase().includes(filter));
        }});
    }});
}}

// Activate tables
makeSortableAndSearchable("topTable", "searchTop");
makeSortableAndSearchable("ipTable", "searchIP");

// Export CSV
function downloadTableAsExcel(tableID) {{
    const table = document.getElementById(tableID);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    let csv = [];
    // headers
    const headers = Array.from(table.querySelectorAll("thead th")).map(th => `"${{th.innerText}}"`).join(",");
    csv.push(headers);
    // visible rows
    rows.forEach(row => {{
        if (!row.classList.contains("hidden-row")) {{
            const cols = Array.from(row.querySelectorAll("td")).map(td => `"${{td.innerText.replace(/"/g, '""')}}"`).join(",");
            csv.push(cols);
        }}
    }});
    const csvFile = new Blob([csv.join("\\n")], {{ type: "text/csv" }});
    const downloadLink = document.createElement("a");
    downloadLink.download = "filtered_results.csv";
    downloadLink.href = window.URL.createObjectURL(csvFile);
    downloadLink.style.display = "none";
    document.body.appendChild(downloadLink);
    downloadLink.click();
    document.body.removeChild(downloadLink);
}}

//--------------------------
// Pagination per table
//--------------------------
function paginateTable(tableId, paginationId, rowsPerPageSelectId) {{

    const table = document.getElementById(tableId);
    const paginationDiv = document.getElementById(paginationId);
    const rowsPerPageSelect = document.getElementById(rowsPerPageSelectId);

    let currentPage = 1;

    function renderPage() {{

        const rowsPerPage = parseInt(rowsPerPageSelect.value);
        const visibleRows = Array.from(table.querySelectorAll("tbody tr:not(.hidden-row)"));
        const totalPages = Math.ceil(visibleRows.length / rowsPerPage) || 1;

        if (currentPage > totalPages) currentPage = totalPages;

        // Hide all
        table.querySelectorAll("tbody tr").forEach(r => r.style.display = "none");

        const start = (currentPage - 1) * rowsPerPage;
        const end = start + rowsPerPage;

        visibleRows.slice(start, end).forEach(r => {{
            r.style.display = "";
        }});

        // Botones
        paginationDiv.innerHTML = "";

        const prevBtn = document.createElement("button");
        prevBtn.textContent = "Prev";
        prevBtn.disabled = currentPage === 1;
        prevBtn.onclick = () => {{
            currentPage--;
            renderPage();
        }};

        const nextBtn = document.createElement("button");
        nextBtn.textContent = "Next";
        nextBtn.disabled = currentPage === totalPages;
        nextBtn.onclick = () => {{
            currentPage++;
            renderPage();
        }};

        const info = document.createElement("span");
        info.style.margin = "0 10px";
        info.textContent = `Page ${{currentPage}} / ${{totalPages}}`;

        paginationDiv.appendChild(prevBtn);
        paginationDiv.appendChild(info);
        paginationDiv.appendChild(nextBtn);
    }}

    rowsPerPageSelect.addEventListener("change", () => {{
        currentPage = 1;
        renderPage();
    }});

    table._renderPage = renderPage;
    renderPage();
}}

function applyAdvancedFilters() {{

    const table = document.getElementById("topTable");

    const textFilter = document.getElementById("searchTop").value.toLowerCase();
    const attackFilter = document.getElementById("filterAttackType").value;
    const operator = document.getElementById("riskOperator").value;
    const riskValue = document.getElementById("riskValue").value;

    const rows = table.querySelectorAll("tbody tr");
    rows.forEach(row => {{

        const rowText = row.innerText.toLowerCase();
        const textMatch = rowText.includes(textFilter);

        // Attack type
        const attackIndex = 2;
        const cellAttack = row.children[attackIndex].innerText.trim().toUpperCase();

        const attackMatch = !attackFilter ||
            cellAttack.includes(attackFilter.toUpperCase());

        // Risk score
        const riskIndex = 4;
        const cellRisk = parseFloat(row.children[riskIndex].innerText.trim());

        let riskMatch = true;

        if (riskValue !== "" && operator !== "") {{

            const value = parseFloat(riskValue);

            if (!isNaN(cellRisk) && !isNaN(value)) {{

                if (operator === ">") riskMatch = cellRisk > value;
                else if (operator === "<") riskMatch = cellRisk < value;
                else if (operator === ">=") riskMatch = cellRisk >= value;
                else if (operator === "<=") riskMatch = cellRisk <= value;
                else if (operator === "=") riskMatch = cellRisk === value;

            }} else {{
                riskMatch = false;
            }}
        }}

        if (textMatch && attackMatch && riskMatch) {{
            row.classList.remove("hidden-row");
        }} else {{
            row.classList.add("hidden-row");
        }}

    }});

    table._renderPage();
}}

document.getElementById("searchTop").addEventListener("keyup", applyAdvancedFilters);
document.getElementById("filterAttackType").addEventListener("change", applyAdvancedFilters);
document.getElementById("riskOperator").addEventListener("change", applyAdvancedFilters);
document.getElementById("riskValue").addEventListener("keyup", applyAdvancedFilters);

// Active pagination
paginateTable("topTable", "topPagination", "topRowsPerPage");
paginateTable("ipTable", "ipPagination", "ipRowsPerPage");

function clearTopFilters() {{

    // Reset inputs
    document.getElementById("searchTop").value = "";
    document.getElementById("filterAttackType").value = "";
    document.getElementById("riskOperator").value = "";
    document.getElementById("riskValue").value = "";

    const table = document.getElementById("topTable");

    table.querySelectorAll("tbody tr").forEach(row => {{
        row.classList.remove("hidden-row");
    }});

    table._renderPage();
}}

</script>
</body>
</html>
"""
# =============================
# Write Output
# =============================

with open("output/attack_report.html", "w", encoding="utf-8") as f:
    f.write(html_report)

print("HTML report generated -> \033[92moutput/attack_report.html\033[0m")