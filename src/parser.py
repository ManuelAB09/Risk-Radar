import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

AWS_WAF_ACTION_STATUS_MAP = {
    "BLOCK": "403",
    "ALLOW": "200",
    "COUNT": "200",
    "CAPTCHA": "429",
    "CHALLENGE": "429",
    "EXCLUDED_AS_COUNT": "200",
}

COLUMN_ALIASES = {
    "ip": ["ip", "srcipv4", "client_ip", "httprequest_clientip", "clientip", "source_ip", "src_ip", "remote_addr"],
    "uri": ["uri", "uri_parsed", "httprequest_uri", "request_uri", "url", "path", "cs_uri_stem"],
    "args": ["args", "query_string", "httprequest_args", "querystring", "cs_uri_query"],
    "method": ["method", "httpmethod", "http_method", "httprequest_httpmethod", "request_method", "cs_method"],
    "status": ["status", "status_code", "response_code", "responsecodesent", "sc_status"],
    "action": ["action", "waf_action", "terminating_action"],
    "timestamp": ["timestamp", "eventtime", "time", "datetime", "date", "event_time", "ts"],
    "user_agent": ["user_agent", "useragent", "ua", "cs_user_agent"],
    "headers": ["headers", "httprequest_headers", "request_headers"],
    "body": ["body", "request_body", "payload"],
    "x_forwarded_for": ["x_forwarded_for", "xff", "forwarded_for"],
    "waf_rule": ["rule_id", "terminatingruleid", "terminating_rule_id", "rule", "matched_rule"],
    "srcisp": ["srcisp", "src_isp", "isp"],
    "srccountry": ["srccountry", "srccountrycode", "country", "src_country"],
    "ja3fingerprint": ["ja3fingerprint", "ja3"],
    "ja4fingerprint": ["ja4fingerprint", "ja4"],
    "requestbodysize": ["requestbodysize", "request_body_size", "body_size"],
}


def normalize_header_key(col_name):
    return re.sub(r"[^a-z0-9]+", "_", str(col_name).strip().lower()).strip("_")


def extract_ua_from_headers(raw_headers):
    text = str(raw_headers or "").strip()
    if not text:
        return ""
    match = re.search(r'"name"\s*:\s*"user-agent"\s*,\s*"value"\s*:\s*"([^"]+)"', text, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    match_plain = re.search(r"user-agent\s*:\s*([^\r\n;|]+)", text, re.IGNORECASE)
    if match_plain:
        return match_plain.group(1).strip()
    return ""


def normalize_timestamp_value(raw_ts):
    val = str(raw_ts or "").strip()
    if not val:
        return ""
    if val.isdigit():
        num = int(val)
        if num > 10**11:
            dt = datetime.fromtimestamp(num / 1000.0, tz=timezone.utc)
        else:
            dt = datetime.fromtimestamp(num, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return val


def load_taxonomy(config_path):
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Taxonomy file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if "classes" not in data or not isinstance(data["classes"], dict):
        raise ValueError("Invalid taxonomy.json: missing 'classes' object.")

    return data


def load_corpus(corpus_path, taxonomy):
    path = Path(corpus_path)
    if not path.exists():
        raise FileNotFoundError(f"Corpus file not found: {path}")

    valid_classes = taxonomy.get("classes", {})
    rows = []

    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for line_num, parts in enumerate(reader, start=1):
            if not parts or all(not cell.strip() for cell in parts):
                continue
            if line_num == 1 and parts[0].strip().lower() == "payload":
                continue
            if len(parts) < 3:
                continue

            payload = ",".join(parts[:-2]).strip()
            attack_type = parts[-2].strip()

            try:
                base_severity = float(parts[-1].strip())
            except ValueError:
                continue

            if attack_type in valid_classes:
                base_severity = float(valid_classes[attack_type]["base_severity"])

            rows.append({
                "payload": payload,
                "attack_type": attack_type,
                "base_severity": base_severity,
            })

    if not rows:
        raise ValueError("Corpus is empty or contains no valid rows.")

    return pd.DataFrame(rows)


def load_requests(requests_path):
    path = Path(requests_path)
    if not path.exists():
        raise FileNotFoundError(f"Requests file not found: {path}")

    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        raw_header = None
        for row in reader:
            if row and any(cell.strip() for cell in row):
                raw_header = row
                break

        if raw_header is None:
            raise ValueError("Requests log file is empty.")

        norm_header = [normalize_header_key(h) for h in raw_header]
        uri_col_idx = next((i for i, c in enumerate(norm_header) if c in COLUMN_ALIASES["uri"]), None)
        args_col_idx = next((i for i, c in enumerate(norm_header) if c in COLUMN_ALIASES["args"]), None)

        if uri_col_idx is None:
            raise ValueError("Input CSV must contain a URI column ('uri', 'URI', or 'httpRequest.uri').")

        flex_col_idx = args_col_idx if args_col_idx is not None else uri_col_idx
        expected_cols = len(norm_header)
        records = []

        for row in reader:
            if not row or all(not cell.strip() for cell in row):
                continue

            if len(row) == expected_cols:
                parsed = row
            elif len(row) > expected_cols:
                trailing_count = expected_cols - flex_col_idx - 1
                prefix = row[:flex_col_idx]
                suffix = row[len(row) - trailing_count:] if trailing_count > 0 else []
                middle_end = len(row) - trailing_count if trailing_count > 0 else len(row)
                reconstructed = ",".join(row[flex_col_idx:middle_end])
                parsed = prefix + [reconstructed] + suffix
            else:
                continue

            records.append(dict(zip(norm_header, [c.strip() for c in parsed])))

    if not records:
        raise ValueError("No valid request rows found in input CSV.")

    raw_df = pd.DataFrame(records)
    canonical = pd.DataFrame(index=raw_df.index)

    for target_field, aliases in COLUMN_ALIASES.items():
        matched_col = next((a for a in aliases if a in raw_df.columns), None)
        canonical[target_field] = raw_df[matched_col] if matched_col else ""

    if not canonical["ip"].replace("", pd.NA).dropna().any():
        raise ValueError("Input CSV must contain a client IP column ('ip', 'srcipv4', 'Client IP', or 'httpRequest.clientIp').")

    if canonical["args"].astype(str).str.strip().any():
        combined_uris = []
        for uri_val, args_val in zip(canonical["uri"], canonical["args"]):
            u = str(uri_val or "").strip()
            q = str(args_val or "").strip().lstrip("?")
            if q and "?" not in u:
                combined_uris.append(f"{u}?{q}")
            elif q and "?" in u:
                combined_uris.append(f"{u}&{q}")
            else:
                combined_uris.append(u)
        canonical["uri"] = combined_uris

    resolved_statuses = []
    for status_val, action_val in zip(canonical["status"], canonical["action"]):
        st = str(status_val or "").strip()
        act = str(action_val or "").strip().upper()
        if st:
            resolved_statuses.append(st)
        elif act in AWS_WAF_ACTION_STATUS_MAP:
            resolved_statuses.append(AWS_WAF_ACTION_STATUS_MAP[act])
        else:
            resolved_statuses.append("200")
    canonical["status"] = resolved_statuses

    resolved_uas = []
    for ua_val, hdr_val in zip(canonical["user_agent"], canonical["headers"]):
        ua = str(ua_val or "").strip()
        if ua:
            resolved_uas.append(ua)
        else:
            extracted = extract_ua_from_headers(hdr_val)
            resolved_uas.append(extracted if extracted else "Unknown")
    canonical["user_agent"] = resolved_uas

    canonical["timestamp"] = canonical["timestamp"].apply(normalize_timestamp_value)
    canonical["method"] = canonical["method"].replace("", "GET").fillna("GET").str.upper()
    canonical["body"] = canonical["body"].fillna("")
    canonical["x_forwarded_for"] = canonical["x_forwarded_for"].fillna("")
    canonical["waf_action"] = canonical["action"].fillna("")
    canonical["waf_rule"] = canonical["waf_rule"].fillna("")
    canonical["srcisp"] = canonical["srcisp"].fillna("")
    canonical["srccountry"] = canonical["srccountry"].fillna("")
    canonical["ja3fingerprint"] = canonical["ja3fingerprint"].fillna("")
    canonical["ja4fingerprint"] = canonical["ja4fingerprint"].fillna("")
    canonical["requestbodysize"] = canonical["requestbodysize"].fillna("")

    keep_cols = [
        "timestamp",
        "ip",
        "method",
        "uri",
        "status",
        "user_agent",
        "body",
        "x_forwarded_for",
        "waf_action",
        "waf_rule",
        "srcisp",
        "srccountry",
        "ja3fingerprint",
        "ja4fingerprint",
        "requestbodysize",
    ]
    return canonical[keep_cols]