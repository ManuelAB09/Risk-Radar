import json
import re
from datetime import datetime, timezone
from pathlib import Path


def build_blocklist_payload(ip_summary_df, taxonomy):
    thresholds = taxonomy.get("risk_thresholds", {})
    high_thr = float(thresholds.get("high", 75.0))
    medium_thr = float(thresholds.get("medium", 50.0))

    high_df = ip_summary_df[ip_summary_df["max_risk"] > high_thr]
    medium_df = ip_summary_df[
        (ip_summary_df["max_risk"] > medium_thr) & (ip_summary_df["max_risk"] <= high_thr)
    ]

    def serialize_ip_records(sub_df, recommended_action):
        entries = []
        for _, row in sub_df.iterrows():
            ip_str = str(row["ip"]).strip()
            cidr = f"{ip_str}/32" if ":" not in ip_str else f"{ip_str}/128"
            entries.append({
                "ip": ip_str,
                "cidr": cidr,
                "max_risk": float(row["max_risk"]),
                "avg_risk": float(row["avg_risk"]),
                "risk_level": row["risk_level"],
                "recommended_action": recommended_action,
                "request_count": int(row["count_requests"]),
                "rpm": float(row["rpm"]),
                "attack_types": row["attack_types"],
                "owasp_categories": row["owasp_categories"],
                "mitre_techniques": row["mitre_techniques"],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            })
        return entries

    immediate_block = serialize_ip_records(high_df, "BLOCK")
    rate_limit_challenge = serialize_ip_records(medium_df, "CHALLENGE_OR_RATE_LIMIT")

    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "policy_thresholds": {
            "immediate_block_gt": high_thr,
            "challenge_gt": medium_thr,
        },
        "summary": {
            "total_unique_ips": int(len(ip_summary_df)),
            "immediate_block_count": len(immediate_block),
            "challenge_count": len(rate_limit_challenge),
        },
        "immediate_block_ips": immediate_block,
        "challenge_ips": rate_limit_challenge,
        "aws_waf_ipv4_addresses": [
            entry["cidr"] for entry in immediate_block if ":" not in entry["ip"]
        ],
    }


def generate_nginx_rules(blocklist_data):
    lines = [
        "# Risk Radar - Auto-generated Nginx Deny Rules",
        f"# Generated UTC: {blocklist_data['generated_at_utc']}",
        "",
    ]
    for entry in blocklist_data["immediate_block_ips"]:
        lines.append(
            f"deny {entry['ip']}; # risk={entry['max_risk']} | {entry['attack_types']}"
        )
    if not blocklist_data["immediate_block_ips"]:
        lines.append("# No High-Risk IPs exceeded the immediate block threshold.")
    return "\n".join(lines) + "\n"


def generate_modsecurity_rules(enriched_df, blocklist_data, taxonomy):
    thresholds = taxonomy.get("risk_thresholds", {})
    high_thr = float(thresholds.get("high", 75.0))
    lines = [
        "# Risk Radar - Auto-generated ModSecurity SecRules",
        f"# Generated UTC: {blocklist_data['generated_at_utc']}",
        "",
    ]
    rule_id = 990100

    high_ips = [entry["ip"] for entry in blocklist_data["immediate_block_ips"]]
    if high_ips:
        escaped_ips = "|".join(re.escape(ip) for ip in high_ips)
        lines.append(
            f'SecRule REMOTE_ADDR "@rx ^(?:{escaped_ips})$" '
            f'"id:{rule_id},phase:1,deny,status:403,log,msg:\'Risk Radar: High-Risk Attacker IP Blocked\'"'
        )
        rule_id += 1

    high_reqs = enriched_df[
        (enriched_df["risk_score"] > high_thr) & (enriched_df["attack_type"] != "benign")
    ]
    seen_patterns = set()
    for _, row in high_reqs.iterrows():
        path_only = str(row["clean_uri"]).split("?")[0]
        atk = str(row["attack_type"])
        key = (atk, path_only)
        if key in seen_patterns or not path_only or path_only == "/":
            continue
        seen_patterns.add(key)
        safe_path = path_only.replace('"', '\\"')
        safe_atk = atk.replace('"', '\\"')
        lines.append(
            f'SecRule REQUEST_URI "@beginsWith {safe_path}" '
            f'"id:{rule_id},phase:2,deny,status:403,log,tag:\'{safe_atk}\',msg:\'Risk Radar Mitigation: {safe_atk} on {safe_path}\'"'
        )
        rule_id += 1

    return "\n".join(lines) + "\n"


def export_mitigations(enriched_df, ip_summary_df, taxonomy, output_dir):
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    blocklist_data = build_blocklist_payload(ip_summary_df, taxonomy)

    blocklist_file = out_path / "blocklist.json"
    nginx_file = out_path / "waf_rules_nginx.conf"
    modsec_file = out_path / "waf_rules_modsec.conf"

    blocklist_file.write_text(json.dumps(blocklist_data, indent=2), encoding="utf-8")
    nginx_file.write_text(generate_nginx_rules(blocklist_data), encoding="utf-8")
    modsec_file.write_text(
        generate_modsecurity_rules(enriched_df, blocklist_data, taxonomy),
        encoding="utf-8",
    )

    return {
        "blocklist_data": blocklist_data,
        "blocklist_path": blocklist_file,
        "nginx_path": nginx_file,
        "modsec_path": modsec_file,
    }