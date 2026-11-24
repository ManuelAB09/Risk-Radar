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


def score_requests(classified_df, taxonomy):
    df = classified_df.copy()
    classes_cfg = taxonomy.get("classes", {})
    thresholds = taxonomy.get("risk_thresholds", {})
    status_mults = taxonomy.get("status_multipliers", {})
    suspicious_uas = [ua.lower() for ua in taxonomy.get("suspicious_user_agents", [])]

    df["effective_ip"] = df.apply(resolve_effective_ip, axis=1)
    seq_idor_indices = detect_sequential_idor(df)
    df["sequential_enum"] = df.index.isin(seq_idor_indices)

    for idx in seq_idor_indices:
        if df.at[idx, "attack_type"] == "benign":
            df.at[idx, "attack_type"] = "idor_enumeration"
            df.at[idx, "model_confidence"] = max(float(df.at[idx, "model_confidence"]), 0.75)

    parsed_ts = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["_parsed_ts"] = parsed_ts

    ip_stats = {}
    for ip_addr, grp in df.groupby("effective_ip"):
        req_count = len(grp)
        non_benign = grp[grp["attack_type"] != "benign"]
        diversity = int(non_benign["attack_type"].nunique())
        ua_count = int(grp["user_agent"].nunique())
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
        cls_info = classes_cfg.get(atk, {})
        owasp_list.append(cls_info.get("owasp_2025", "Unknown"))
        mitre_list.append(cls_info.get("mitre_attack", "Unknown"))

        ip_info = ip_stats[row["effective_ip"]]
        notes = []

        if atk == "benign":
            sec_atk = row.get("secondary_type", "benign")
            sec_conf = float(row.get("secondary_confidence", 0.0))
            if conf >= 0.55 or sec_atk == "benign" or sec_conf < 0.25:
                risk_scores.append(0.0)
                risk_levels.append("None")
                context_notes.append("clean")
                continue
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

        ua_lower = str(row.get("user_agent", "")).lower()
        behavior_bonus = 0.0
        if any(sig in ua_lower for sig in suspicious_uas) or ua_lower in ("", "unknown", "-"):
            behavior_bonus += 5.0
            notes.append("automated-ua")
        if ip_info["ua_count"] > 2:
            behavior_bonus += 4.0
            notes.append("ua-rotation")

        method_upper = str(row.get("method", "GET")).upper()
        if method_upper in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "PROPFIND"):
            behavior_bonus += 5.0
            notes.append(f"method-{method_upper}")
        elif method_upper == "POST":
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