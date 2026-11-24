# Risk Radar

Risk Radar is a modular Python threat-triage engine for Web Application Firewall (WAF) logs. It classifies malicious HTTP requests across 22 attack categories mapped to **OWASP Top 10:2025** and **MITRE ATT&CK**, computes a context-aware risk score (`0–100`), generates ready-to-deploy mitigation rules, and builds an offline SOC HTML dashboard.

## Key Capabilities

- **Native AWS WAF & Standard CSV Ingestion**: Directly parses AWS WAF Console exports (*Sampled requests CSV*), AWS WAF Full Logs (Athena / CloudWatch CSV exports), and standard reverse-proxy CSV logs without manual preprocessing.
- **Hybrid ML + Lexical Classifier**: Combines iterative URL/HTML decoding, character n-grams (`char_wb` 2–5), word/operator tokens, Shannon entropy, and 17 syntactic security indicators using a balanced multinomial `LogisticRegression` pipeline.
- **Model Persistence & Auto-Invalidation**: Persists trained artifacts (`models/risk_radar.joblib`) with a SHA-256 fingerprint of the corpus and taxonomy, automatically retraining whenever either file changes.
- **Context-Aware Risk Engine**: Weights base attack severity with HTTP status exposure (`200`/`500` vs. `403`/`404`), automated/rotated `User-Agent` strings, HTTP methods, request velocity (**RPM**), multi-vector IP diversity, `X-Forwarded-For` resolution, and behavioral sequential IDOR detection.
- **Actionable Mitigation Outputs**: Exports enriched request logs, per-IP risk leaderboards, an AWS WAF IPSet-compatible JSON blocklist, ModSecurity `SecRule` signatures, Nginx `deny` rules, and a standalone interactive Dark Mode HTML report.

## Project Structure

```text
Risk_Radar/
|-- main.py                       CLI entrypoint and pipeline orchestrator
|-- README.md                     Project documentation
|-- requirements.txt              Pinned Python dependencies
|-- config/
|   `-- taxonomy.json             22 attack classes, OWASP/MITRE mappings, thresholds & multipliers
|-- corpus/
|   `-- attack_corpus.csv         Labeled payload corpus used to train the classifier
|-- input/
|   `-- requests.csv              Input WAF / HTTP request log to analyze
|-- models/
|   `-- risk_radar.joblib         Cached model artifact + SHA-256 fingerprint (auto-generated)
|-- src/
|   |-- __init__.py
|   |-- parser.py                 Tolerant CSV parser with native AWS WAF normalization
|   |-- features.py               Iterative URI decoder, entropy & 17 lexical security features
|   |-- model.py                  Hybrid ColumnTransformer pipeline, CV evaluator & joblib cache
|   |-- scoring.py                Contextual risk scoring, RPM calculation & sequential IDOR detection
|   |-- mitigation.py             JSON blocklist (CIDR), ModSecurity & Nginx rule generator
|   `-- dashboard.py              Self-contained offline SOC HTML dashboard generator
`-- output/
    |-- requests_enriched.csv     All requests sorted by descending risk score with context signals
    |-- risk_by_ip.csv            Aggregated max/avg risk, RPM, status codes & vectors per IP
    |-- blocklist.json            High-risk immediate block IPs (CIDR) & medium-risk challenge IPs
    |-- waf_rules_modsec.conf     Auto-generated ModSecurity SecRule directives
    |-- waf_rules_nginx.conf      Auto-generated Nginx IP deny list
    `-- report.html               Interactive SOC incident triage dashboard