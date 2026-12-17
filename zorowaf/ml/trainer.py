"""
ZoroWAF - Model Training, Benchmarking & Evaluation Pipeline
Trains and benchmarks multiple candidate classifiers across 6 classes:
[BENIGN, SQLI, XSS, SSRF, CMDI, PATH_TRAVERSAL]
Performs 5-Fold Stratified Cross-Validation, model comparison, adversarial
evasion testing, and exports full artifacts & benchmark metadata.
"""
import json
import time
from typing import Dict, Any, List

import joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from zorowaf.core.config import DATA_DIR, METADATA_FILE, MODEL_DIR, MODEL_FILE
from zorowaf.core.feature_extractor import LexicalFeatureExtractor
from zorowaf.core.normalizer import RequestNormalizer
from zorowaf.ml.dataset import generate_augmented_dataset


class LexicalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn compatible transformer for 24 engineered lexical features."""

    def __init__(self):
        self._extractor = None

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        if self._extractor is None:
            self._extractor = LexicalFeatureExtractor()
        return self._extractor.extract_batch_vectors(X)


def _build_feature_union() -> FeatureUnion:
    return FeatureUnion([
        (
            "char_tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(2, 4),
                min_df=2,
                sublinear_tf=True,
                max_features=4500,
            ),
        ),
        (
            "lexical",
            Pipeline([
                ("extractor", LexicalTransformer()),
                ("scaler", StandardScaler(with_mean=False)),
            ]),
        ),
    ])


ADVERSARIAL_EVAL_CASES = [
    ("%2527%2520OR%2520%25271%2527%253D%25271", "SQLI"),
    ("1' /*!50000UNION*/ /*!50000SELECT*/ 1,2,3--", "SQLI"),
    ("1' UN/**/ION SE/**/LECT null,version()--", "SQLI"),
    ("&lt;script&gt;alert(1)&lt;/script&gt;", "XSS"),
    ("\\u003cimg src=x onerror=alert(1)\\u003e", "XSS"),
    ("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "XSS"),
    ("http://2130706433:8080/admin", "SSRF"),
    ("http://0x7f000001/latest/meta-data/", "SSRF"),
    ("%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "PATH_TRAVERSAL"),
    ("127.0.0.1%3B%20cat%20%2Fetc%2Fpasswd", "CMDI"),
    ("How to optimize SELECT queries in PostgreSQL?", "BENIGN"),
    ("O'Reilly Media Python & C++ Architecture Book", "BENIGN"),
]


def train_zorowaf_model(target_count_per_class: int = 600) -> Dict[str, Any]:
    print("[*] Generating and augmenting 6-class dataset...")
    raw_texts, labels = generate_augmented_dataset(target_count_per_class=target_count_per_class)

    normalizer = RequestNormalizer()
    print("[*] Normalizing dataset (anti-evasion simulation)...")
    texts = [normalizer.normalize(t) for t in raw_texts]

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    dataset_snapshot = [{"text": t, "label": l} for t, l in zip(raw_texts[:250], labels[:250])]
    with open(DATA_DIR / "sample_dataset.json", "w", encoding="utf-8") as f:
        json.dump(dataset_snapshot, f, indent=2)

    classes = sorted(list(set(labels)))
    print(f"[*] Total dataset size: {len(texts)} samples across {len(classes)} classes: {classes}")

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.20, random_state=42, stratify=labels
    )
    print(f"[*] Train set: {len(X_train)}, Test set: {len(X_test)}")

    candidates = {
        "LogisticRegression": LogisticRegression(
            C=2.5,
            max_iter=1500,
            class_weight="balanced",
            solver="lbfgs",
            random_state=42,
        ),
        "CalibratedLinearSVC": CalibratedClassifierCV(
            LinearSVC(C=1.5, class_weight="balanced", random_state=42, max_iter=20000, tol=1e-3),
            cv=3,
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=120,
            max_depth=24,
            class_weight="balanced",
            n_jobs=-1,
            random_state=42,
        ),
    }

    benchmarks: List[Dict[str, Any]] = []
    trained_pipelines: Dict[str, Pipeline] = {}

    for name, clf in candidates.items():
        print(f"[*] Benchmarking candidate model: {name}...")
        pipe = Pipeline([
            ("features", _build_feature_union()),
            ("clf", clf),
        ])
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        train_sec = time.perf_counter() - t0

        t_inf = time.perf_counter()
        preds = pipe.predict(X_test)
        inf_ms = ((time.perf_counter() - t_inf) / len(X_test)) * 1000.0

        acc = float(accuracy_score(y_test, preds))
        _, _, f1_w, _ = precision_recall_fscore_support(y_test, preds, labels=classes, average="weighted")

        benchmarks.append({
            "model": name,
            "accuracy": round(acc, 4),
            "weighted_f1": round(float(f1_w), 4),
            "train_time_sec": round(train_sec, 3),
            "inference_latency_ms": round(inf_ms, 3),
        })
        trained_pipelines[name] = pipe
        print(f"    -> Accuracy: {acc * 100:.2f}% | F1: {f1_w:.4f} | Latency: {inf_ms:.3f} ms/req")

    # Select LogisticRegression as primary production engine for sub-ms calibrated probabilities
    # unless another candidate beats it by > 0.5% accuracy while staying < 1.0ms
    best_name = "LogisticRegression"
    best_entry = next(b for b in benchmarks if b["model"] == best_name)
    for b in benchmarks:
        if b["accuracy"] > best_entry["accuracy"] + 0.005 and b["inference_latency_ms"] < 1.0:
            best_name = b["model"]
            best_entry = b

    pipeline = trained_pipelines[best_name]
    print(f"[+] Selected Production Model: {best_name}")

    # 5-Fold Stratified Cross-Validation on selected pipeline
    print("[*] Running 5-Fold Stratified Cross-Validation...")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(pipeline, texts, labels, cv=skf, scoring="f1_weighted")
    cv_mean = float(np.mean(cv_scores))
    cv_std = float(np.std(cv_scores))
    print(f"[+] 5-Fold CV Weighted F1: {cv_mean:.4f} +/- {cv_std:.4f}")

    # Detailed evaluation on holdout test set
    start_eval = time.perf_counter()
    y_pred = pipeline.predict(X_test)
    eval_latency_ms = ((time.perf_counter() - start_eval) / len(X_test)) * 1000.0

    acc = float(accuracy_score(y_test, y_pred))
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, labels=classes, average="weighted")
    cm = confusion_matrix(y_test, y_pred, labels=classes).tolist()
    report = classification_report(y_test, y_pred, output_dict=True)

    # Adversarial evasion check
    adv_passed = 0
    for raw_payload, expected_cls in ADVERSARIAL_EVAL_CASES:
        norm_payload = normalizer.normalize(raw_payload)
        pred_cls = pipeline.predict([norm_payload])[0]
        if pred_cls == expected_cls:
            adv_passed += 1
    adv_rate = round(adv_passed / len(ADVERSARIAL_EVAL_CASES), 4)
    print(f"[+] Adversarial Evasion Suite: {adv_passed}/{len(ADVERSARIAL_EVAL_CASES)} ({adv_rate * 100:.1f}%)")

    # Save model artifact
    print(f"[*] Saving production pipeline to {MODEL_FILE}...")
    joblib.dump(pipeline, MODEL_FILE, compress=3)

    metadata = {
        "model_name": f"ZoroWAF Hybrid Dual-Layer Classifier ({best_name})",
        "selected_model": best_name,
        "architecture": (
            f"Character n-gram TF-IDF (2-4) + {len(LexicalFeatureExtractor.FEATURE_NAMES)} "
            f"Engineered Lexical Features + {best_name}"
        ),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "classes": classes,
        "feature_count_lexical": len(LexicalFeatureExtractor.FEATURE_NAMES),
        "metrics": {
            "accuracy": round(acc, 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1_score": round(float(f1), 4),
            "cv_5fold_f1_mean": round(cv_mean, 4),
            "cv_5fold_f1_std": round(cv_std, 4),
            "adversarial_evasion_pass_rate": adv_rate,
            "inference_latency_ms": round(eval_latency_ms, 3),
            "training_samples": len(X_train),
            "test_samples": len(X_test),
        },
        "model_benchmarks": benchmarks,
        "confusion_matrix": {
            "classes": classes,
            "matrix": cm,
        },
        "classification_report": report,
    }

    with open(METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] Model metadata saved to {METADATA_FILE}.")
    return metadata


if __name__ == "__main__":
    train_zorowaf_model()
