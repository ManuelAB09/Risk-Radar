import math
import re

import pandas as pd

HEX_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_ENC_RE = re.compile(r"%25[0-9a-fA-F]{2}")
SHELL_CHAIN_RE = re.compile(r"\|\||&&|;|\$\(|`")
REMOTE_SCHEME_RE = re.compile(
    r"(?:http|https|file|gopher|dict|php|expect|jar|ldap|rmi)://",
    re.IGNORECASE,
)
DIGIT_TOKEN_RE = re.compile(r"\b\d+\b")
AUTH_ENDPOINT_RE = re.compile(
    r"/(?:login|logon|signin|auth|oauth2?/token|wp-login|owa/auth|sso|session|verify-otp|check-username)(?:[/?#.]|$)",
    re.IGNORECASE,
)
UPLOAD_ENDPOINT_RE = re.compile(
    r"/(?:upload|import|files|attachments|media/upload|async-upload)(?:[/?#.]|$)",
    re.IGNORECASE,
)
BROWSER_UA_RE = re.compile(r"(?:mozilla/5\.0|chrome/|safari/|firefox/|edg/)", re.IGNORECASE)
JA4_NO_ALPN_RE = re.compile(r"^[tq]\d{2}[di]\d{4}00_", re.IGNORECASE)


def parse_body_size(raw_val):
    text = str(raw_val or "").strip()
    if not text:
        return 0
    try:
        return max(int(float(text)), 0)
    except ValueError:
        return 0


def compute_payload_complexity(raw_uri, clean_uri):
    score = 1.0
    if HEX_ENC_RE.search(raw_uri):
        score += 0.15
    if DOUBLE_ENC_RE.search(raw_uri) or "%00" in raw_uri.lower():
        score += 0.15
    if SHELL_CHAIN_RE.search(clean_uri):
        score += 0.25
    if REMOTE_SCHEME_RE.search(clean_uri):
        score += 0.30
    if len(raw_uri) > 400:
        score += 0.25
    elif len(raw_uri) > 200:
        score += 0.15
    return min(score, 2.0)


def classify_risk_level(score, thresholds):
    if score > thresholds.get("high", 75.0):
        return "High"
    if score > thresholds.get("medium", 50.0):
        return "Medium"
    if score > thresholds.get("low", 25.0):
        return "Low"
    if score > thresholds.get("very_low", 10.0):
        return "Very Low"
    return "None"


def resolve_effective_ip(row):
    xff = str(row.get("x_forwarded_for", "")).strip()
    if xff:
        candidate = xff.split(",")[0].strip()
        if candidate:
            return candidate
    return str(row["ip"]).strip()


def detect_sequential_idor(df):
    templates = df["clean_uri"].apply(lambda u: DIGIT_TOKEN_RE.sub("{num}", u))
    numeric_values = df["clean_uri"].apply(lambda u: tuple(DIGIT_TOKEN_RE.findall(u)))
    temp_df = pd.DataFrame({
        "effective_ip": df["effective_ip"],
        "template": templates,
        "nums": numeric_values,
        "has_nums": numeric_values.apply(lambda t: len(t) > 0),
    })

    flagged_indices = set()
    for _, group in temp_df[temp_df["has_nums"]].groupby(["effective_ip", "template"]):
        if len(group) >= 3 and group["nums"].nunique() >= 3:
            flagged_indices.update(group.index.tolist())

    return flagged_indices


def detect_blind_auth_bruteforce(df):
    methods = df["method"].astype(str).str.upper() if "method" in df.columns else pd.Series("GET", index=df.index)
    statuses = df["status"].astype(str).str.strip() if "status" in df.columns else pd.Series("200", index=df.index)
    waf_actions = (
        df["waf_action"].astype(str).str.upper().str.strip()
        if "waf_action" in df.columns
        else pd.Series("", index=df.index)
    )
    body_sizes = (
        df["requestbodysize"].apply(parse_body_size)
        if "requestbodysize" in df.columns
        else pd.Series(0, index=df.index)
    )
    ja3_vals = (
        df["ja3fingerprint"].astype(str).str.strip()
        if "ja3fingerprint" in df.columns
        else pd.Series("", index=df.index)
    )
    ja4_vals = (
        df["ja4fingerprint"].astype(str).str.strip()
        if "ja4fingerprint" in df.columns
        else pd.Series("", index=df.index)
    )

    is_auth_post = (methods == "POST") & df["clean_uri"].apply(lambda u: bool(AUTH_ENDPOINT_RE.search(str(u))))
    is_denied = statuses.isin(["401", "403", "429"]) | waf_actions.isin(["BLOCK", "DENY", "CHALLENGE", "CAPTCHA"])

    temp_df = pd.DataFrame({
        "effective_ip": df["effective_ip"],
        "is_auth_post": is_auth_post,
        "is_denied": is_denied,
        "has_body": body_sizes > 0,
        "ja3": ja3_vals,
        "ja4": ja4_vals,
    })

    flagged_indices = set()
    for _, group in temp_df[temp_df["is_auth_post"]].groupby("effective_ip"):
        unique_ja3 = {v for v in group["ja3"] if v}
        unique_ja4 = {v for v in group["ja4"] if v}
        has_tls_rotation = len(unique_ja3) >= 2 or len(unique_ja4) >= 2
        if (
            len(group) >= 4
            or (len(group) >= 3 and (group["is_denied"].any() or group["has_body"].all() or has_tls_rotation))
        ):
            flagged_indices.update(group.index.tolist())

    return flagged_indices


def score_requests(classified_df, taxonomy):
    df = classified_df.copy()
    classes_cfg = taxonomy.get("classes", {})
    thresholds = taxonomy.get("risk_thresholds", {})
    status_mults = taxonomy.get("status_multipliers", {})
    suspicious_uas = [ua.lower() for ua in taxonomy.get("suspicious_user_agents", [])]
    cloud_isp_keywords = [kw.lower() for kw in taxonomy.get("cloud_hosting_isp_keywords", [])]

    for col in ("srcisp", "srccountry", "ja3fingerprint", "ja4fingerprint", "requestbodysize", "waf_action", "waf_rule"):
        if col not in df.columns:
            df[col] = ""
        else:
            df[col] = df[col].fillna("").astype(str)

    df["effective_ip"] = df.apply(resolve_effective_ip, axis=1)
    seq_idor_indices = detect_sequential_idor(df)
    blind_auth_indices = detect_blind_auth_bruteforce(df)
    df["sequential_enum"] = df.index.isin(seq_idor_indices)
    df["blind_auth_bf"] = df.index.isin(blind_auth_indices)

    for idx in seq_idor_indices:
        if df.at[idx, "attack_type"] in ("benign", "scanner"):
            df.at[idx, "attack_type"] = "idor_enumeration"
            df.at[idx, "model_confidence"] = max(float(df.at[idx, "model_confidence"]), 0.75)

    for idx in blind_auth_indices:
        if df.at[idx, "attack_type"] in ("benign", "scanner", "security_misconfig"):
            df.at[idx, "attack_type"] = "credential_stuffing"
            df.at[idx, "model_confidence"] = max(float(df.at[idx, "model_confidence"]), 0.78)

    has_tls_telemetry = bool(
        (df["ja3fingerprint"].str.strip() != "").any() or (df["ja4fingerprint"].str.strip() != "").any()
    )

    parsed_ts = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["_parsed_ts"] = parsed_ts

    ip_stats = {}
    for ip_addr, grp in df.groupby("effective_ip"):
        req_count = len(grp)
        non_benign = grp[grp["attack_type"] != "benign"]
        diversity = int(non_benign["attack_type"].nunique())
        ua_count = int(grp["user_agent"].nunique())
        ja3_unique = {v.strip() for v in grp["ja3fingerprint"] if v.strip()}
        ja4_unique = {v.strip() for v in grp["ja4fingerprint"] if v.strip()}
        tls_fp_count = max(len(ja3_unique), len(ja4_unique))
        valid_ts = grp["_parsed_ts"].dropna()

        if len(valid_ts) >= 2:
            span_seconds = max((valid_ts.max() - valid_ts.min()).total_seconds(), 1.0)
            rpm = round((req_count / span_seconds) * 60.0, 2)
        else:
            rpm = 1.0 if req_count == 1 else 0.0

        ip_stats[ip_addr] = {
            "count": req_count,
            "diversity": diversity,
            "ua_count": ua_count,
            "tls_fp_count": tls_fp_count,
            "rpm": rpm,
        }

    risk_scores = []
    risk_levels = []
    owasp_list = []
    mitre_list = []
    context_notes = []

    for _, row in df.iterrows():
        atk = row["attack_type"]
        conf = float(row["model_confidence"])
        method_upper = str(row.get("method", "GET")).upper()
        body_size = parse_body_size(row.get("requestbodysize", ""))
        src_isp_lower = str(row.get("srcisp", "")).strip().lower()
        is_cloud_isp = bool(src_isp_lower and any(kw in src_isp_lower for kw in cloud_isp_keywords))
        ja3_val = str(row.get("ja3fingerprint", "")).strip()
        ja4_val = str(row.get("ja4fingerprint", "")).strip()
        waf_rule_val = str(row.get("waf_rule", "")).strip()
        waf_action_upper = str(row.get("waf_action", "")).strip().upper()
        ua_lower = str(row.get("user_agent", "")).lower()

        is_blind_large_upload = (
            atk == "benign"
            and method_upper == "POST"
            and body_size >= 102400
            and bool(UPLOAD_ENDPOINT_RE.search(str(row["clean_uri"])))
        )

        if is_blind_large_upload and (is_cloud_isp or any(sig in ua_lower for sig in suspicious_uas)):
            atk = "unrestricted_upload"
            conf = max(conf, 0.72)

        cls_info = classes_cfg.get(atk, {})
        owasp_list.append(cls_info.get("owasp_2025", "Unknown"))
        mitre_list.append(cls_info.get("mitre_attack", "Unknown"))

        ip_info = ip_stats[row["effective_ip"]]
        notes = []

        if atk == "benign":
            sec_atk = row.get("secondary_type", "benign")
            sec_conf = float(row.get("secondary_confidence", 0.0))
            if not is_blind_large_upload and (conf >= 0.55 or sec_atk == "benign" or sec_conf < 0.25):
                risk_scores.append(0.0)
                risk_levels.append("None")
                context_notes.append("clean")
                continue
            if is_blind_large_upload:
                base_points = 22.0
                notes.append(f"large-upload-body:{body_size}B")
            else:
                sec_info = classes_cfg.get(sec_atk, {})
                base_points = float(sec_info.get("base_severity", 0.3)) * 55.0 * (1.0 - conf) * 0.45
                notes.append(f"low-conf-benign({sec_atk})")
        else:
            base_sev = float(cls_info.get("base_severity", 0.5))
            cls_mult = float(cls_info.get("multiplier", 1.0))
            base_points = base_sev * 58.0 * (0.75 + 0.25 * cls_mult)

        complexity = compute_payload_complexity(row["raw_uri"], row["clean_uri"])
        complexity_bonus = (complexity - 1.0) * 14.0

        status_str = str(row.get("status", "200")).strip()
        status_factor = float(status_mults.get(status_str, 1.0))
        if status_str in ("200", "201", "101") and atk != "benign":
            notes.append(f"http-{status_str}-exposed")
        elif status_str in ("500", "502"):
            notes.append(f"server-err-{status_str}")
        elif status_str in ("400", "403", "404") and atk != "benign":
            notes.append(f"blocked-{status_str}")

        behavior_bonus = 0.0
        if any(sig in ua_lower for sig in suspicious_uas) or ua_lower in ("", "unknown", "-"):
            behavior_bonus += 5.0
            notes.append("automated-ua")
        if ip_info["ua_count"] > 2:
            behavior_bonus += 4.0
            notes.append("ua-rotation")

        if method_upper in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "PROPFIND"):
            behavior_bonus += 5.0
            notes.append(f"method-{method_upper}")
        elif method_upper == "POST":
            behavior_bonus += 2.5

        if method_upper in ("POST", "PUT", "PATCH") and body_size > 0:
            if body_size >= 32768:
                behavior_bonus += 7.0
                notes.append(f"oversized-body:{body_size}B")
            elif body_size >= 4096:
                behavior_bonus += 4.0
                notes.append(f"large-body:{body_size}B")

        if is_cloud_isp:
            behavior_bonus += 3.5
            notes.append("cloud-isp")

        if ip_info["tls_fp_count"] > 2:
            behavior_bonus += 4.0
            notes.append("tls-rotation")

        if has_tls_telemetry:
            if not ja3_val and not ja4_val:
                behavior_bonus += 3.0
                notes.append("missing-tls-fp")
            elif ja4_val and BROWSER_UA_RE.search(ua_lower) and JA4_NO_ALPN_RE.search(ja4_val):
                behavior_bonus += 4.5
                notes.append("ua-tls-mismatch")

        if waf_rule_val and waf_rule_val.lower() not in ("-", "default_action", "none"):
            notes.append(f"waf-rule:{waf_rule_val}")
            if waf_action_upper in ("COUNT", "CHALLENGE", "CAPTCHA"):
                behavior_bonus += 2.5

        behavior_bonus += min(3.5 * math.log1p(ip_info["count"]), 10.0)
        if ip_info["rpm"] >= 30.0 and ip_info["count"] >= 3:
            behavior_bonus += 4.5
            notes.append(f"burst-{ip_info['rpm']}rpm")
        if ip_info["diversity"] > 1:
            behavior_bonus += min(4.0 * (ip_info["diversity"] - 1), 10.0)
            notes.append(f"multi-vector({ip_info['diversity']})")
        if row["sequential_enum"]:
            behavior_bonus += 6.0
            notes.append("sequential-idor")
        if row["blind_auth_bf"]:
            behavior_bonus += 6.0
            notes.append("blind-auth-bruteforce")

        conf_scale = 0.72 + 0.28 * conf
        raw_score = (base_points + complexity_bonus + behavior_bonus) * status_factor * conf_scale
        final_score = min(round(raw_score, 2), 99.9)

        risk_scores.append(final_score)
        risk_levels.append(classify_risk_level(final_score, thresholds))
        context_notes.append("; ".join(notes) if notes else "standard")

    df["owasp_2025"] = owasp_list
    df["mitre_attack"] = mitre_list
    df["risk_score"] = risk_scores
    df["risk_level"] = risk_levels
    df["context_signals"] = context_notes
    df.drop(columns=["_parsed_ts"], inplace=True)
    df.sort_values(["risk_score", "model_confidence"], ascending=[False, False], inplace=True)
    df.reset_index(drop=True, inplace=True)
    return df


def aggregate_risk_by_ip(enriched_df, taxonomy):
    thresholds = taxonomy.get("risk_thresholds", {})
    df = enriched_df.copy()
    for col in ("srcisp", "srccountry", "ja3fingerprint", "ja4fingerprint", "waf_rule"):
        if col not in df.columns:
            df[col] = ""
        else:
            df[col] = df[col].fillna("").astype(str)

    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)

    rows = []
    for ip_addr, grp in df.groupby("effective_ip"):
        req_count = len(grp)
        max_risk = round(float(grp["risk_score"].max()), 2)
        avg_risk = round(float(grp["risk_score"].mean()), 2)
        malicious = grp[grp["attack_type"] != "benign"]
        mal_count = len(malicious)

        if mal_count > 0:
            atk_counts = malicious["attack_type"].value_counts()
            attack_types_str = ", ".join(f"{k} ({v})" for k, v in atk_counts.items())
            owasp_str = ", ".join(sorted(malicious["owasp_2025"].unique()))
            mitre_str = ", ".join(sorted(malicious["mitre_attack"].unique()))
        else:
            attack_types_str = "benign"
            owasp_str = "None (Legitimate)"
            mitre_str = "None"

        statuses = ", ".join(sorted(grp["status"].astype(str).unique()))
        uas = ", ".join(sorted(grp["user_agent"].astype(str).unique()))
        countries = ", ".join(sorted({v.strip().upper() for v in grp["srccountry"] if v.strip()}))
        isps = ", ".join(sorted({v.strip() for v in grp["srcisp"] if v.strip()}))
        waf_rules = ", ".join(
            sorted({v.strip() for v in grp["waf_rule"] if v.strip() and v.strip().lower() != "default_action"})
        )
        tls_fps = sorted({v.strip() for v in list(grp["ja4fingerprint"]) + list(grp["ja3fingerprint"]) if v.strip()})
        tls_summary = f"{len(tls_fps)} unique" if tls_fps else ""

        valid_ts = grp["_ts"].dropna()
        if len(valid_ts) >= 2:
            span_seconds = max((valid_ts.max() - valid_ts.min()).total_seconds(), 1.0)
            rpm = round((req_count / span_seconds) * 60.0, 2)
            first_seen = str(grp.loc[valid_ts.idxmin(), "timestamp"])
            last_seen = str(grp.loc[valid_ts.idxmax(), "timestamp"])
        elif len(valid_ts) == 1:
            rpm = 1.0
            first_seen = str(grp.loc[valid_ts.index[0], "timestamp"])
            last_seen = first_seen
        else:
            rpm = 0.0
            first_seen = ""
            last_seen = ""

        rows.append({
            "ip": ip_addr,
            "max_risk": max_risk,
            "avg_risk": avg_risk,
            "risk_level": classify_risk_level(max_risk, thresholds),
            "count_requests": req_count,
            "malicious_requests": mal_count,
            "rpm": rpm,
            "src_country": countries,
            "src_isp": isps,
            "tls_fingerprints": tls_summary,
            "waf_rules": waf_rules,
            "attack_types": attack_types_str,
            "owasp_categories": owasp_str,
            "mitre_techniques": mitre_str,
            "status_codes": statuses,
            "user_agents": uas,
            "first_seen": first_seen,
            "last_seen": last_seen,
        })

    ip_df = pd.DataFrame(rows)
    ip_df.sort_values(["max_risk", "avg_risk", "count_requests"], ascending=[False, False, False], inplace=True)
    ip_df.reset_index(drop=True, inplace=True)
    return ip_df