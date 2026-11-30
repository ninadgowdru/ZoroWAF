"""
ZoroWAF - Model Training & Evaluation Pipeline
Trains a hybrid TF-IDF + Lexical statistical classifier for multi-class attack detection.
Evaluates precision, recall, F1, and produces model metadata.
"""
import json
import time
from pathlib import Path
from typing import Dict, Any

import numpy as np
import joblib
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_recall_fscore_support

from zorowaf.core.config import MODEL_DIR, MODEL_FILE, METADATA_FILE, DATA_DIR
from zorowaf.core.normalizer import RequestNormalizer
from zorowaf.core.feature_extractor import LexicalFeatureExtractor
from zorowaf.ml.dataset import generate_augmented_dataset

class LexicalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn compatible transformer for lexical features"""
    def __init__(self):
        self._extractor = None

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        if self._extractor is None:
            self._extractor = LexicalFeatureExtractor()
        return self._extractor.extract_batch_vectors(X)

def train_zorowaf_model(target_count_per_class: int = 600) -> Dict[str, Any]:
    print("[*] Generating and augmenting multi-class dataset...")
    raw_texts, labels = generate_augmented_dataset(target_count_per_class=target_count_per_class)
    
    # Preprocessing / normalization pass
    normalizer = RequestNormalizer()
    print("[*] Normalizing dataset (anti-evasion simulation)...")
    texts = [normalizer.normalize(t) for t in raw_texts]
    
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    # Save dataset snapshot
    dataset_snapshot = [{"text": t, "label": l} for t, l in zip(raw_texts[:200], labels[:200])]
    with open(DATA_DIR / "sample_dataset.json", "w", encoding="utf-8") as f:
        json.dump(dataset_snapshot, f, indent=2)

    print(f"[*] Total dataset size: {len(texts)} samples across 4 classes: BENIGN, SQLI, XSS, SSRF.")
    
    # Train / Test split
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.20, random_state=42, stratify=labels
    )
    print(f"[*] Train set: {len(X_train)}, Test set: {len(X_test)}")

    # Dual-layer feature pipeline
    feature_union = FeatureUnion([
        ('char_tfidf', TfidfVectorizer(
            analyzer='char_wb',
            ngram_range=(2, 4),
            min_df=2,
            sublinear_tf=True,
            max_features=3500
        )),
        ('lexical', Pipeline([
            ('extractor', LexicalTransformer()),
            ('scaler', StandardScaler(with_mean=False))
        ]))
    ])

    classifier = LogisticRegression(
        C=2.5,
        max_iter=1500,
        class_weight='balanced',
        solver='lbfgs',
        random_state=42
    )

    pipeline = Pipeline([
        ('features', feature_union),
        ('clf', classifier)
    ])

    print("[*] Training hybrid ML pipeline...")
    start_train = time.time()
    pipeline.fit(X_train, y_train)
    train_duration = time.time() - start_train
    print(f"[+] Model trained in {train_duration:.2f} seconds.")

    # Evaluation
    print("[*] Evaluating model on unseen test set...")
    start_eval = time.time()
    y_pred = pipeline.predict(X_test)
    eval_latency_ms = ((time.time() - start_eval) / len(X_test)) * 1000.0

    acc = float(accuracy_score(y_test, y_pred))
    classes = sorted(list(set(labels)))
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, labels=classes, average='weighted')
    cm = confusion_matrix(y_test, y_pred, labels=classes).tolist()
    report = classification_report(y_test, y_pred, output_dict=True)

    print(f"[+] Test Accuracy: {acc * 100:.2f}%")
    print(f"[+] Weighted F1-Score: {f1:.4f}")
    print(f"[+] Average Inference Latency: {eval_latency_ms:.3f} ms / request")

    # Save artifacts
    print(f"[*] Saving model pipeline to {MODEL_FILE}...")
    joblib.dump(pipeline, MODEL_FILE, compress=3)

    metadata = {
        "model_name": "ZoroWAF Hybrid Dual-Layer Classifier",
        "architecture": "Character n-gram TF-IDF (2-4) + 16 Engineered Lexical Features + Logistic Regression",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "classes": classes,
        "metrics": {
            "accuracy": round(acc, 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1_score": round(float(f1), 4),
            "inference_latency_ms": round(eval_latency_ms, 3),
            "training_samples": len(X_train),
            "test_samples": len(X_test)
        },
        "confusion_matrix": {
            "classes": classes,
            "matrix": cm
        },
        "classification_report": report
    }

    with open(METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] Model metadata successfully saved to {METADATA_FILE}.")
    return metadata

if __name__ == "__main__":
    train_zorowaf_model()

