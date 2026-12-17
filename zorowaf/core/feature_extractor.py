"""
ZoroWAF - Statistical & Lexical Feature Extractor
Extracts 24 engineered numeric features from normalized text payloads
covering SQLi, XSS, SSRF, Command Injection, and Path Traversal.
"""
import math
import re
from typing import Dict, List
import numpy as np

SQL_KEYWORDS = [
    r"\bselect\b", r"\bunion\b", r"\binsert\b", r"\bupdate\b", r"\bdelete\b",
    r"\bdrop\b", r"\bexec\b", r"\bbenchmark\b", r"\bsleep\b", r"\bwaitfor\b",
    r"\bpg_sleep\b", r"\binformation_schema\b", r"\border\s+by\b", r"\bgroup\s+by\b",
    r"\bhaving\b", r"\bdeclare\b", r"\bconcat\b", r"\bversion\(\)", r"@@version",
    r"\bextractvalue\b", r"\bupdatexml\b", r"\bxp_cmdshell\b",
    r"--", r"/\*", r"'\s*or\s+", r'"\s*or\s+', r"'\s*and\s+", r"\bunion\s+all\b",
]

XSS_KEYWORDS = [
    r"<script", r"</script>", r"javascript:", r"vbscript:", r"data:text/html",
    r"onerror\s*=", r"onload\s*=", r"onclick\s*=", r"onmouseover\s*=",
    r"onfocus\s*=", r"ontoggle\s*=", r"eval\(", r"alert\(", r"confirm\(", r"prompt\(",
    r"document\.cookie", r"document\.domain", r"window\.location", r"localstorage\.",
    r"<svg", r"<iframe", r"<img\b", r"<body\b", r"<embed\b", r"<object\b",
    r"constructor\.constructor",
]

SSRF_KEYWORDS = [
    r"169\.254\.169\.254", r"127\.0\.0\.1", r"\blocalhost\b", r"0\.0\.0\.0",
    r"0x7f", r"2130706433", r"017700000001", r"metadata\.google\.internal",
    r"metadata\.azure", r"latest/meta-data", r"latest/user-data", r"computemetadata",
    r"instance-data", r"\[::1\]", r"::ffff:127\.0\.0\.1",
    r"file://", r"gopher://", r"dict://", r"ldap://", r"sftp://", r"tftp://",
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"192\.168\.\d{1,3}\.\d{1,3}",
    r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}",
]

CMDI_KEYWORDS = [
    r";\s*(cat|ls|id|whoami|uname|pwd|nc|bash|sh|curl|wget|python|perl|php|ping)\b",
    r"\|\s*(cat|ls|id|whoami|uname|pwd|nc|bash|sh|curl|wget|grep|awk)\b",
    r"&&\s*(cat|ls|id|whoami|uname|pwd|nc|bash|sh|curl|wget|rm)\b",
    r"\|\|\s*(cat|ls|id|whoami|uname|pwd|nc|bash|sh|curl|wget)\b",
    r"\$\([^)]+\)",
    r"`[^`]+`",
    r"/bin/(sh|bash|dash|zsh)",
    r"\bcmd\.exe\b",
    r"\bpowershell(\.exe)?\b",
    r"/etc/(passwd|shadow|hosts)",
]

PATH_TRAVERSAL_KEYWORDS = [
    r"\.\./", r"\.\.\\", r"\.\.\.\.//",
    r"/etc/passwd", r"/etc/shadow", r"/etc/hosts", r"/proc/self/environ",
    r"c:/windows/win\.ini", r"c:\\windows\\win\.ini", r"boot\.ini",
    r"web\.config", r"\.htaccess", r"\.env\b",
]

SPECIAL_CHARS = set("'<>;()[]{}=/\\%$&|:,-.*#\"!+@^~`?")


def calculate_entropy(text: str) -> float:
    """Calculate Shannon Entropy (bits per character) of the string."""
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
        "cmdi_keyword_count",
        "traversal_keyword_count",
        "has_script_tag",
        "has_sql_tautology",
        "has_ip_pattern",
        "has_special_protocol",
        "has_shell_metachar",
        "has_traversal_pattern",
        "max_consecutive_special",
        "quote_count",
        "angle_bracket_count",
        "paren_balance_mismatch",
        "url_count",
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

        # Domain-specific keyword counts
        sql_count = sum(1 for pat in SQL_KEYWORDS if re.search(pat, lower_text))
        xss_count = sum(1 for pat in XSS_KEYWORDS if re.search(pat, lower_text))
        ssrf_count = sum(1 for pat in SSRF_KEYWORDS if re.search(pat, lower_text))
        cmdi_count = sum(1 for pat in CMDI_KEYWORDS if re.search(pat, lower_text))
        traversal_count = sum(1 for pat in PATH_TRAVERSAL_KEYWORDS if re.search(pat, lower_text))

        # Structural / heuristic indicators
        has_script = 1.0 if re.search(r"<script|<svg|<iframe|<img[^>]{0,60}on\w+\s*=", lower_text) else 0.0
        has_sql_tautology = 1.0 if re.search(r"(\b\d+\s*=\s*\d+\b|'[^']{1,16}'\s*=\s*'[^']{1,16}'|\"[^\"]{1,16}\"\s*=\s*\"[^\"]{1,16}\")", lower_text) else 0.0
        has_ip = 1.0 if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\blocalhost\b|\[::1\]", lower_text) else 0.0
        has_special_proto = 1.0 if re.search(r"\b(file|gopher|dict|ldap|sftp|tftp)://", lower_text) else 0.0
        has_shell_meta = 1.0 if re.search(r"(;|\|\||&&|\$\(|`)[^\n]{0,40}\b(cat|ls|id|whoami|bash|sh|curl|wget|nc|ping)\b", lower_text) else 0.0
        has_traversal = 1.0 if re.search(r"(\.\./|\.\.\\){2,}|/etc/(passwd|shadow)|windows[/\\]win\.ini", lower_text) else 0.0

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

        quote_count = text.count("'") + text.count('"') + text.count("`")
        angle_bracket_count = text.count("<") + text.count(">")
        paren_mismatch = abs(text.count("(") - text.count(")")) + abs(text.count("{") - text.count("}"))
        url_count = len(re.findall(r"https?://", lower_text))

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
            "cmdi_keyword_count": float(cmdi_count),
            "traversal_keyword_count": float(traversal_count),
            "has_script_tag": float(has_script),
            "has_sql_tautology": float(has_sql_tautology),
            "has_ip_pattern": float(has_ip),
            "has_special_protocol": float(has_special_proto),
            "has_shell_metachar": float(has_shell_meta),
            "has_traversal_pattern": float(has_traversal),
            "max_consecutive_special": float(max_consec),
            "quote_count": float(quote_count),
            "angle_bracket_count": float(angle_bracket_count),
            "paren_balance_mismatch": float(paren_mismatch),
            "url_count": float(url_count),
        }

    def extract_vector(self, text: str) -> np.ndarray:
        feats = self.extract_features(text)
        return np.array([feats[name] for name in self.FEATURE_NAMES], dtype=np.float32)

    def extract_batch_vectors(self, texts: List[str]) -> np.ndarray:
        return np.array([self.extract_vector(t) for t in texts], dtype=np.float32)
