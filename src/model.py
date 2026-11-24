import hashlib
from pathlib import Path

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import LabelEncoder, MaxAbsScaler

from src.features import LexicalSecurityExtractor, prepare_feature_frame


def build_classifier_pipeline():
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "text",
                FeatureUnion([
                    (
                        "char_ngrams",
                        TfidfVectorizer(
                            analyzer="char_wb",
                            ngram_range=(2, 5),
                            sublinear_tf=True,
                            min_df=1,
                        ),
                    ),
                    (
                        "word_tokens",
                        TfidfVectorizer(
                            analyzer="word",
                            token_pattern=r"[a-zA-Z0-9_$.:=;<>|*]{2,}",
                            ngram_range=(1, 2),
                            sublinear_tf=True,
                            min_df=1,
                        ),
                    ),
                ]),
                "clean_uri",
            ),
            (
                "lexical_stats",
                Pipeline([
                    ("extractor", LexicalSecurityExtractor()),
                    ("scaler", MaxAbsScaler()),
                ]),
                ["raw_uri", "clean_uri"],
            ),
        ],
        remainder="drop",
    )

    return Pipeline([
        ("features", preprocessor),
        (
            "clf",
            LogisticRegression(
                class_weight="balanced",
                C=3.0,
                max_iter=500,
                random_state=42,
            ),
        ),
    ])


def compute_artifact_fingerprint(corpus_path, config_path):
    hasher = hashlib.sha256()
    for path_str in (corpus_path, config_path):
        path = Path(path_str)
        if path.exists():
            hasher.update(path.read_bytes())
    return hasher.hexdigest()


def evaluate_model(corpus_df, n_splits=4):
    X = prepare_feature_frame(corpus_df, "payload")
    encoder = LabelEncoder()
    y = encoder.fit_transform(corpus_df["attack_type"])

    min_class_count = int(corpus_df["attack_type"].value_counts().min())
    effective_splits = max(2, min(n_splits, min_class_count))

    pipeline = build_classifier_pipeline()
    cv = StratifiedKFold(n_splits=effective_splits, shuffle=True, random_state=42)
    oof_preds = cross_val_predict(pipeline, X, y, cv=cv)

    macro_f1 = f1_score(y, oof_preds, average="macro")
    weighted_f1 = f1_score(y, oof_preds, average="weighted")
    report = classification_report(
        y,
        oof_preds,
        target_names=encoder.classes_,
        zero_division=0,
    )

    return {
        "n_splits": effective_splits,
        "macro_f1": round(float(macro_f1), 4),
        "weighted_f1": round(float(weighted_f1), 4),
        "report": report,
    }


def train_and_save_model(corpus_df, model_path, fingerprint=""):
    X = prepare_feature_frame(corpus_df, "payload")
    encoder = LabelEncoder()
    y = encoder.fit_transform(corpus_df["attack_type"])

    pipeline = build_classifier_pipeline()
    pipeline.fit(X, y)

    artifact = {
        "pipeline": pipeline,
        "label_encoder": encoder,
        "fingerprint": fingerprint,
    }

    target = Path(model_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, target)
    return artifact


def load_or_train_model(corpus_df, model_path, corpus_path, config_path, force_retrain=False):
    target = Path(model_path)
    fingerprint = compute_artifact_fingerprint(corpus_path, config_path)

    if target.exists() and not force_retrain:
        artifact = joblib.load(target)
        if artifact.get("fingerprint") == fingerprint:
            return artifact, False

    artifact = train_and_save_model(corpus_df, target, fingerprint=fingerprint)
    return artifact, True


def predict_requests(artifact, requests_df):
    pipeline = artifact["pipeline"]
    encoder = artifact["label_encoder"]

    X_features = prepare_feature_frame(requests_df, "uri")
    probs = pipeline.predict_proba(X_features)
    sorted_idx = np.argsort(probs, axis=1)[:, ::-1]

    result = requests_df.copy()
    result["raw_uri"] = X_features["raw_uri"]
    result["clean_uri"] = X_features["clean_uri"]
    result["attack_type"] = encoder.inverse_transform(sorted_idx[:, 0])
    result["model_confidence"] = np.round(probs[np.arange(len(probs)), sorted_idx[:, 0]], 4)
    result["secondary_type"] = encoder.inverse_transform(sorted_idx[:, 1])
    result["secondary_confidence"] = np.round(probs[np.arange(len(probs)), sorted_idx[:, 1]], 4)
    return result