import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from datasets.preprocessing import domain_parts, normalize_url, registered_domain
from detection.domain_detector import DomainDetector
from features.domain_features import analyse_brand, fold_homoglyphs, levenshtein

KB = Path(__file__).resolve().parents[1] / "knowledge_base/brand_domains.json"
OFFICIAL = json.loads(KB.read_text(encoding="utf-8"))["records"]


def test_homoglyph_folding():
    assert fold_homoglyphs("paypa1") == "paypal"
    assert fold_homoglyphs("sb1") == "sbl"
    assert levenshtein("sbl", "sbi") == 1


def test_official_domain_detected():
    m = analyse_brand("https://www.sbi.co.in/", OFFICIAL)
    assert any(x.kind == "official" for x in m)
    assert not any(x.kind in ("homoglyph", "typosquat", "deceptive_subdomain") for x in m)


def test_homoglyph_detected():
    m = analyse_brand("https://paypa1.example/login", OFFICIAL)
    assert any(x.kind == "homoglyph" for x in m)


def test_deceptive_subdomain_detected():
    m = analyse_brand("https://sbi.co.in.login-verify.example/", OFFICIAL)
    assert any(x.kind == "deceptive_subdomain" for x in m)


def test_brand_in_path_ignored():
    assert analyse_brand("https://news.example/sbi-results", OFFICIAL) == []


def test_unknown_domain_has_no_impersonation_signal():
    assert analyse_brand("https://completely-unrelated.example/", OFFICIAL) == []


def test_url_normalization_is_stable():
    assert normalize_url("HTTPS://SBI-Co.In:443/verify?x=1#f") == "https://sbi-co.in:443/verify?x=1"
    assert registered_domain("https://sbi.co.in.login-verify.example/") != "sbi.co.in"
    assert domain_parts("https://www.sbi.co.in/")[0] == "sbi.co.in"


def test_domain_detector_unknown_domain_is_not_suspicious():
    d = DomainDetector()
    r = d.analyse("completely-unknown-xyz.example")
    assert not [s for s in r.signals if s.weight > 0]


def test_hdfc_brand_plus_lure_domain_is_flagged():
    matches = analyse_brand("https://hdfcbanksecure-login.example/verify", OFFICIAL)
    assert any(m.kind == "brand_plus_keyword" and m.brand == "HDFC Bank" for m in matches)


def test_brand_name_in_path_does_not_trigger_impersonation_even_with_lure_words():
    assert analyse_brand("https://unrelated.example/hdfcbank-secure-login/verify", OFFICIAL) == []


def test_legitimate_official_hdfc_subdomain_is_not_typosquat():
    matches = analyse_brand("https://netbanking.hdfcbank.com/login", OFFICIAL)
    assert any(m.kind == "official" for m in matches)
    assert not any(m.kind in ("homoglyph", "typosquat", "deceptive_subdomain") for m in matches)


def test_cyrillic_homoglyph_brand_is_detected():
    # Cyrillic characters visually imitate the Latin PayPal hostname token.
    matches = analyse_brand("https://раураl.example/login", OFFICIAL)
    assert any(match.kind == "homoglyph" and match.brand == "PayPal" for match in matches)


def test_unrelated_domain_with_secure_path_is_not_brand_impersonation():
    matches = analyse_brand("https://ordinary-business.example/secure-login/help", OFFICIAL)
    assert matches == []
