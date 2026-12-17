"""
Unit Tests for ZoroWAF 24-Dimensional Statistical & Lexical Feature Extractor
"""
import numpy as np
import pytest
from zorowaf.core.feature_extractor import LexicalFeatureExtractor, calculate_entropy


@pytest.fixture(scope="module")
def extractor():
    return LexicalFeatureExtractor()


def test_shannon_entropy():
    assert calculate_entropy("") == 0.0
    assert calculate_entropy("aaaaaa") == 0.0
    assert calculate_entropy("ab") == pytest.approx(1.0)
    assert calculate_entropy("aB9$xQ!7zP@2kL#5") > 3.5


def test_feature_vector_shape_and_dtype(extractor):
    vec = extractor.extract_vector("' OR '1'='1")
    assert isinstance(vec, np.ndarray)
    assert vec.shape == (len(LexicalFeatureExtractor.FEATURE_NAMES),)
    assert vec.dtype == np.float32
    assert len(LexicalFeatureExtractor.FEATURE_NAMES) == 24


def test_empty_feature_extraction(extractor):
    feats = extractor.extract_features("")
    assert all(v == 0.0 for v in feats.values())


def test_sqli_features_detected(extractor):
    feats = extractor.extract_features("1' UNION SELECT 1, version() FROM users WHERE '1'='1'--")
    assert feats["sql_keyword_count"] >= 3.0
    assert feats["has_sql_tautology"] == 1.0
    assert feats["quote_count"] >= 3.0


def test_xss_features_detected(extractor):
    feats = extractor.extract_features("<script>alert(document.cookie)</script>")
    assert feats["xss_keyword_count"] >= 3.0
    assert feats["has_script_tag"] == 1.0
    assert feats["angle_bracket_count"] == 4.0


def test_ssrf_features_detected(extractor):
    feats = extractor.extract_features("http://169.254.169.254/latest/meta-data/")
    assert feats["ssrf_keyword_count"] >= 2.0
    assert feats["has_ip_pattern"] == 1.0
    assert feats["url_count"] == 1.0


def test_cmdi_and_traversal_features_detected(extractor):
    cmdi_feats = extractor.extract_features("127.0.0.1; cat /etc/passwd")
    assert cmdi_feats["cmdi_keyword_count"] >= 1.0
    assert cmdi_feats["has_shell_metachar"] == 1.0

    trav_feats = extractor.extract_features("../../../../etc/passwd")
    assert trav_feats["traversal_keyword_count"] >= 2.0
    assert trav_feats["has_traversal_pattern"] == 1.0
