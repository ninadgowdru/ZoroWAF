"""
ZoroWAF - Statistical & Lexical Feature Extractor
Extracts engineered numeric features from normalized text payloads.
"""
import math
import re
from typing import Dict, List, Any
import numpy as np

SQL_KEYWORDS = [
    r'\bselect\b', r'\bunion\b', r'\binsert\b', r'\bupdate\b', r'\bdelete\b',
    r'\bdrop\b', r'\bexec\b', r'\bbenchmark\b', r'\bsleep\b', r'\bwaitfor\b',
    r'\binformation_schema\b', r'\border\s+by\b', r'\bgroup\s+by\b',
    r'\bwhere\b', r'\bfrom\b', r'\bdeclare\b', r'\bconcat\b', r'\bversion\(\)',
    r'--', r'/\*', r'#', r"'\s*or\s*", r'"\s*or\s*'
]

XSS_KEYWORDS = [
    r'<script', r'</script>', r'javascript:', r'vbscript:', r'data:text/html',
    r'onerror\s*=', r'onload\s*=', r'onclick\s*=', r'onmouseover\s*=',
    r'onfocus\s*=', r'eval\(', r'alert\(', r'confirm\(', r'prompt\(',
    r'document\.cookie', r'document\.domain', r'window\.location',
    r'<svg', r'<iframe', r'<img', r'<body', r'<embed', r'<object'
]

SSRF_KEYWORDS = [
    r'169\.254\.169\.254', r'127\.0\.0\.1', r'localhost', r'0\.0\.0\.0',
    r'0x7f', r'2130706433', r'017700000001', r'metadata\.google\.internal',
    r'latest/meta-data', r'latest/user-data', r'instance-data',
    r'file://', r'gopher://', r'dict://', r'ldap://', r'sftp://',
    r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    r'192\.168\.\d{1,3}\.\d{1,3}',
    r'172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
]

SPECIAL_CHARS = set("'<>;()[]{}=/\\%$&|:,-.*#\"!+@^~`?")

def calculate_entropy(text: str) -> float:
    """Calculate Shannon Entropy of the string"""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

class LexicalFeatureExtractor:
    FEATURE_NAMES = [
        "length",
        "log_length",
        "entropy",
        "special_char_count",
        "special_char_ratio",
        "digit_count",
        "digit_ratio",
        "uppercase_ratio",
        "sql_keyword_count",
        "xss_keyword_count",
        "ssrf_keyword_count",
        "has_script_tag",
        "has_sql_tautology",
        "has_ip_pattern",
        "has_special_protocol",
        "max_consecutive_special"
    ]

    def extract_features(self, text: str) -> Dict[str, float]:
        if not text:
            return {name: 0.0 for name in self.FEATURE_NAMES}

        length = len(text)
        log_length = math.log1p(length)
        entropy = calculate_entropy(text)

        special_count = sum(1 for ch in text if ch in SPECIAL_CHARS)
        special_ratio = special_count / length if length > 0 else 0.0

        digit_count = sum(1 for ch in text if ch.isdigit())
        digit_ratio = digit_count / length if length > 0 else 0.0

        alpha_count = sum(1 for ch in text if ch.isalpha())
        upper_count = sum(1 for ch in text if ch.isupper())
        upper_ratio = upper_count / alpha_count if alpha_count > 0 else 0.0

        lower_text = text.lower()

        # Keyword counts
        sql_count = sum(1 for pat in SQL_KEYWORDS if re.search(pat, lower_text))
        xss_count = sum(1 for pat in XSS_KEYWORDS if re.search(pat, lower_text))
        ssrf_count = sum(1 for pat in SSRF_KEYWORDS if re.search(pat, lower_text))

        # Boolean flags
        has_script = 1.0 if bool(re.search(r'<script|<svg|<img.*onerror', lower_text)) else 0.0
        has_sql_tautology = 1.0 if bool(re.search(r'(\b\d+\b\s*=\s*\b\d+\b|\'.*?\'\s*=\s*\'.*?\')', lower_text)) else 0.0
        has_ip = 1.0 if bool(re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b|localhost', lower_text)) else 0.0
        has_special_proto = 1.0 if bool(re.search(r'\b(file|gopher|dict|ldap)://', lower_text)) else 0.0

        # Consecutive special characters
        max_consec = 0
        curr_consec = 0
        for ch in text:
            if ch in SPECIAL_CHARS:
                curr_consec += 1
                if curr_consec > max_consec:
                    max_consec = curr_consec
            else:
                curr_consec = 0

        return {
            "length": float(length),
            "log_length": float(log_length),
            "entropy": float(entropy),
            "special_char_count": float(special_count),
            "special_char_ratio": float(special_ratio),
            "digit_count": float(digit_count),
            "digit_ratio": float(digit_ratio),
            "uppercase_ratio": float(upper_ratio),
            "sql_keyword_count": float(sql_count),
            "xss_keyword_count": float(xss_count),
            "ssrf_keyword_count": float(ssrf_count),
            "has_script_tag": float(has_script),
            "has_sql_tautology": float(has_sql_tautology),
            "has_ip_pattern": float(has_ip),
            "has_special_protocol": float(has_special_proto),
            "max_consecutive_special": float(max_consec)
        }

    def extract_vector(self, text: str) -> np.ndarray:
        feats = self.extract_features(text)
        return np.array([feats[name] for name in self.FEATURE_NAMES], dtype=np.float32)

    def extract_batch_vectors(self, texts: List[str]) -> np.ndarray:
        return np.array([self.extract_vector(t) for t in texts], dtype=np.float32)

