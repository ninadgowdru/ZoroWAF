"""
ZoroWAF - Real-time ML Inference Engine
Loads trained model pipeline, applies anti-evasion normalization, extracts
24 lexical features, performs calibrated multi-class inference across 6 classes:
[BENIGN, SQLI, XSS, SSRF, CMDI, PATH_TRAVERSAL]
"""
import time
from pathlib import Path
from typing import Dict, Any, Optional
import joblib

from zorowaf.core.config import MODEL_FILE, config
from zorowaf.core.normalizer import RequestNormalizer
from zorowaf.core.feature_extractor import LexicalFeatureExtractor
from zorowaf.ml.trainer import train_zorowaf_model, LexicalTransformer  # noqa: F401 (needed for unpickling)


class SecurityVerdict:
    ALLOW = "ALLOW"
    SUSPICIOUS = "SUSPICIOUS"
    BLOCK = "BLOCK"


ALL_CLASSES = ["BENIGN", "SQLI", "XSS", "SSRF", "CMDI", "PATH_TRAVERSAL"]


class ZoroClassifier:
    def __init__(self, model_path: Optional[Path] = None, auto_train: bool = True):
        self.model_path = model_path or MODEL_FILE
        self.normalizer = RequestNormalizer()
        self.feature_extractor = LexicalFeatureExtractor()
        self.pipeline = None
        self._load_or_train(auto_train)

    def _load_or_train(self, auto_train: bool):
        if self.model_path.exists():
            try:
                self.pipeline = joblib.load(self.model_path)
                # Ensure loaded model matches current 6-class taxonomy
                if set(ALL_CLASSES) != set(getattr(self.pipeline, "classes_", [])):
                    raise ValueError("Model taxonomy outdated; retraining for 6-class support.")
            except Exception as e:
                print(f"[!] Warning: Reloading/retraining model ({e})...")
                if auto_train:
                    train_zorowaf_model()
                    self.pipeline = joblib.load(self.model_path)
        else:
            if auto_train:
                print(f"[*] Model not found at {self.model_path}. Initiating training...")
                train_zorowaf_model()
                self.pipeline = joblib.load(self.model_path)
            else:
                raise FileNotFoundError(f"Model not found at {self.model_path}")

    def _is_module_enabled(self, attack_class: str) -> bool:
        mapping = {
            "SQLI": config.ENABLE_SQLI_DETECTION,
            "XSS": config.ENABLE_XSS_DETECTION,
            "SSRF": config.ENABLE_SSRF_DETECTION,
            "CMDI": config.ENABLE_CMDI_DETECTION,
            "PATH_TRAVERSAL": config.ENABLE_TRAVERSAL_DETECTION,
        }
        return mapping.get(attack_class, True)

    def analyze_payload(self, raw_text: str) -> Dict[str, Any]:
        """Runs real-time inference on a payload string."""
        start_time = time.perf_counter()
        normalized_text = self.normalizer.normalize(raw_text) if config.ENABLE_NORMALIZER else raw_text

        features = self.feature_extractor.extract_features(normalized_text)
        empty_probs = {cls_name: (0.999 if cls_name == "BENIGN" else 0.0) for cls_name in ALL_CLASSES}

        # Empty or whitespace
        if not normalized_text.strip():
            latency = (time.perf_counter() - start_time) * 1000.0
            return {
                "verdict": SecurityVerdict.ALLOW,
                "is_threat": False,
                "predicted_class": "BENIGN",
                "confidence": 0.999,
                "threat_score": 0.001,
                "probabilities": empty_probs,
                "latency_ms": round(latency, 3),
                "features": features,
                "explanation": "Empty or benign parameter payload.",
                "normalized_text": normalized_text,
            }

        # Fast-Path Pre-filter: Pure numeric IDs or clean short alphanumeric tokens
        is_pure_digits = normalized_text.isdigit()
        is_clean_token = (
            features["special_char_count"] == 0
            and features["sql_keyword_count"] == 0
            and features["xss_keyword_count"] == 0
            and features["ssrf_keyword_count"] == 0
            and features["cmdi_keyword_count"] == 0
            and features["traversal_keyword_count"] == 0
            and features["has_ip_pattern"] == 0
            and features["has_special_protocol"] == 0
            and len(normalized_text) < 32
        )
        if is_pure_digits or is_clean_token:
            latency = (time.perf_counter() - start_time) * 1000.0
            return {
                "verdict": SecurityVerdict.ALLOW,
                "is_threat": False,
                "predicted_class": "BENIGN",
                "confidence": 0.999,
                "threat_score": 0.001,
                "probabilities": empty_probs,
                "latency_ms": round(latency, 3),
                "features": features,
                "explanation": "Fast-path pre-filter: Clean primitive identifier with zero threat indicators.",
                "normalized_text": normalized_text,
            }

        # Predict calibrated class probabilities
        probs = self.pipeline.predict_proba([normalized_text])[0]
        classes = self.pipeline.classes_
        prob_dict = {cls_name: round(float(p), 4) for cls_name, p in zip(classes, probs)}

        top_idx = probs.argmax()
        pred_class = str(classes[top_idx])
        top_prob = float(probs[top_idx])

        threat_score = round(1.0 - prob_dict.get("BENIGN", 1.0), 4)

        if pred_class != "BENIGN" and not self._is_module_enabled(pred_class):
            verdict = SecurityVerdict.ALLOW
            is_threat = False
            explanation = f"Detection module for {pred_class} is currently disabled."
        elif threat_score >= config.BLOCK_THRESHOLD and pred_class != "BENIGN":
            verdict = SecurityVerdict.BLOCK
            is_threat = True
            explanation = f"High confidence {pred_class} attack pattern detected (threat score: {threat_score:.1%})."
        elif threat_score >= config.SUSPICIOUS_THRESHOLD and pred_class != "BENIGN":
            verdict = SecurityVerdict.SUSPICIOUS
            is_threat = True
            explanation = f"Moderate suspicion of {pred_class} payload (threat score: {threat_score:.1%})."
        else:
            verdict = SecurityVerdict.ALLOW
            is_threat = False
            explanation = f"Normal traffic pattern (benign probability: {prob_dict.get('BENIGN', 0.0):.1%})."

        latency = (time.perf_counter() - start_time) * 1000.0

        return {
            "verdict": verdict,
            "is_threat": is_threat,
            "predicted_class": pred_class,
            "confidence": round(top_prob, 4),
            "threat_score": threat_score,
            "probabilities": prob_dict,
            "latency_ms": round(latency, 3),
            "features": features,
            "explanation": explanation,
            "normalized_text": normalized_text,
        }
