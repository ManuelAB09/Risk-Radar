import argparse
from pathlib import Path

from tabulate import tabulate

from src.dashboard import generate_html_dashboard
from src.mitigation import export_mitigations
from src.model import evaluate_model, load_or_train_model, predict_requests
from src.parser import load_corpus, load_requests, load_taxonomy
from src.scoring import aggregate_risk_by_ip, score_requests


def parse_args():
    parser = argparse.ArgumentParser(description="Risk Radar - WAF Threat Triage Engine")
    parser.add_argument("--config", default="config/taxonomy.json", help="Path to taxonomy JSON")
    parser.add_argument("--corpus", default="corpus/attack_corpus.csv", help="Path to training corpus CSV")
    parser.add_argument("--input", default="input/requests.csv", help="Path to input WAF logs CSV")
    parser.add_argument("--model", default="models/risk_radar.joblib", help="Path to persisted model artifact")
    parser.add_argument("--output-dir", default="output", help="Directory for generated reports")
    parser.add_argument("--evaluate", action="store_true", help="Run stratified cross-validation metrics")
    parser.add_argument("--train-only", action="store_true", help="Train and persist the model without scoring logs")
    parser.add_argument("--force-retrain", action="store_true", help="Force retraining even if corpus hash matches")
    parser.add_argument("--tune", action="store_true", help="Run GridSearchCV hyperparameter tuning before saving")
    return parser.parse_args()


def main():
    args = parse_args()
    taxonomy = load_taxonomy(args.config)
    corpus_df = load_corpus(args.corpus, taxonomy)

    print(f"[+] Loaded taxonomy ({len(taxonomy['classes'])} classes) and corpus ({len(corpus_df)} payloads).")

    if args.tune:
        print("[*] Running GridSearchCV hyperparameter tuning (4-fold Macro F1)...")

    artifact, retrained = load_or_train_model(
        corpus_df=corpus_df,
        model_path=args.model,
        corpus_path=args.corpus,
        config_path=args.config,
        force_retrain=args.force_retrain,
        tune=args.tune,
    )

    if artifact.get("best_params"):
        print(f"[+] Tuned Best CV Macro F1 : {artifact['best_cv_score']:.4f}")
        print(f"[+] Tuned Best Params      : {artifact['best_params']}")

    status_msg = "trained and saved" if retrained else "loaded from cache"
    print(f"[+] Model {status_msg} -> {args.model}")

    if args.evaluate:
        metrics = evaluate_model(corpus_df, params=artifact.get("best_params"))
        print(f"\n=== Stratified {metrics['n_splits']}-Fold Cross-Validation ===")
        print(f"Macro F1    : {metrics['macro_f1']:.4f}")
        print(f"Weighted F1 : {metrics['weighted_f1']:.4f}\n")
        print(metrics["report"])

    if args.train_only:
        return

    requests_df = load_requests(args.input)
    classified_df = predict_requests(artifact, requests_df)
    enriched_df = score_requests(classified_df, taxonomy)
    ip_summary_df = aggregate_risk_by_ip(enriched_df, taxonomy)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    enriched_path = output_dir / "requests_enriched.csv"
    ip_risk_path = output_dir / "risk_by_ip.csv"
    dashboard_path = output_dir / "report.html"

    enriched_df.to_csv(enriched_path, index=False)
    ip_summary_df.to_csv(ip_risk_path, index=False)

    mitigation_artifacts = export_mitigations(enriched_df, ip_summary_df, taxonomy, output_dir)
    generate_html_dashboard(
        enriched_df=enriched_df,
        ip_summary_df=ip_summary_df,
        blocklist_data=mitigation_artifacts["blocklist_data"],
        taxonomy=taxonomy,
        output_path=dashboard_path,
    )

    print(f"[+] Scored {len(enriched_df)} requests across {len(ip_summary_df)} unique IPs.")
    preview_cols = ["ip", "max_risk", "avg_risk", "risk_level", "count_requests", "rpm", "attack_types"]
    print("\n" + tabulate(ip_summary_df[preview_cols].head(12), headers="keys", tablefmt="simple", showindex=False))
    print(f"\n[+] Enriched requests -> {enriched_path}")
    print(f"[+] IP Risk summary   -> {ip_risk_path}")
    print(f"[+] Blocklist JSON    -> {mitigation_artifacts['blocklist_path']}")
    print(f"[+] ModSecurity rules -> {mitigation_artifacts['modsec_path']}")
    print(f"[+] Nginx deny rules  -> {mitigation_artifacts['nginx_path']}")
    print(f"[+] HTML Dashboard    -> {dashboard_path}")


if __name__ == "__main__":
    main()
