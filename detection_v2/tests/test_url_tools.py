import socket
import pytest
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock
from detection_v2 import url_tools
from detection_v2.url_tools import (
    levenshtein,
    brand_impersonation,
    lexical_features,
    domain_age_days,
    resolve_domain_ip,
    is_ip_in_ranges,
    load_feed,
    load_ip_ranges,
    in_feed,
)
from detection_v2.brands import BRANDS


class TestLevenshtein:
    def test_identical_strings(self):
        assert levenshtein("abc", "abc") == 0

    def test_empty_strings(self):
        assert levenshtein("", "") == 0

    def test_one_empty(self):
        assert levenshtein("abc", "") == 3
        assert levenshtein("", "abc") == 3

    def test_single_char_diff(self):
        assert levenshtein("abc", "abd") == 1

    def test_substitution(self):
        assert levenshtein("kitten", "sitting") == 3

    def test_transposition(self):
        assert levenshtein("abc", "bac") == 2

    def test_different_lengths(self):
        assert levenshtein("cat", "cats") == 1
        assert levenshtein("cats", "cat") == 1


class TestBrandImpersonation:
    def test_exact_brand_domain_not_flagged(self):
        result = brand_impersonation("attt.com.tn", BRANDS)
        assert result == []

    def test_catches_levenshtein_impersonation(self):
        result = brand_impersonation("attt-t.com", BRANDS)
        assert len(result) == 1
        assert result[0]["brand"] == "ATTT"
        assert result[0]["distance"] <= 2

    def test_catches_suffix_impersonation(self):
        result = brand_impersonation("attt-info.com", BRANDS)
        assert len(result) == 1
        assert result[0]["brand"] == "ATTT"

    def test_no_false_positive_unrelated_domain(self):
        result = brand_impersonation("google.com", BRANDS)
        assert result == []

    def test_catches_cnss_impersonation(self):
        result = brand_impersonation("cnss-tunisia.com", BRANDS)
        assert len(result) == 1
        assert result[0]["brand"] == "CNSS"


class TestLexicalFeatures:
    def test_normal_url(self):
        features = lexical_features("https://example.com/path")
        assert features["path_length"] == 5
        assert features["subdomain_count"] == 0

    def test_url_with_ip(self):
        features = lexical_features("http://192.168.1.1/login")
        assert features["has_ip_host"] is True

    def test_url_with_at_symbol(self):
        features = lexical_features("http://user@example.com")
        assert features["has_at_symbol"] is True

    def test_digit_ratio(self):
        features = lexical_features("http://a1b2c3.com")
        assert features["digit_ratio"] > 0

    def test_shortener_domain(self):
        features = lexical_features("http://bit.ly/xyz")
        assert features["is_shortener"] is True

    def test_https_in_path(self):
        features = lexical_features("http://example.com/https/path")
        assert features["https_in_path"] is True

    def test_suspicious_tld(self):
        features = lexical_features("http://example.xyz")
        assert features["suspicious_tld"] is True

    def test_subdomain_count(self):
        features = lexical_features("http://a.b.c.example.com")
        assert features["subdomain_count"] == 3


class TestDomainAgeDays:
    def test_returns_none_on_network_error(self, monkeypatch):
        monkeypatch.setattr("requests.get", MagicMock(side_effect=Exception("Network error")))
        result = domain_age_days("example.com")
        assert result is None

    def test_parses_rdap_registration_event(self, monkeypatch):
        registered = datetime.now() - timedelta(days=42)
        response = MagicMock()
        response.json.return_value = {
            "events": [
                {"eventAction": "last changed", "eventDate": "2001-01-01T00:00:00Z"},
                {"eventAction": "registration",
                 "eventDate": registered.strftime("%Y-%m-%dT%H:%M:%SZ")},
            ]
        }
        monkeypatch.setattr("requests.get", MagicMock(return_value=response))
        monkeypatch.setattr(url_tools, "_DOMAIN_AGE_CACHE", {})
        assert domain_age_days("rdap-events.example") == 42

    @pytest.mark.parametrize("url", [
        "http://a.online", "http://a.tk", "http://a.top", "http://a.site",
    ])
    def test_fixed_suspicious_tlds(self, url):
        assert lexical_features(url)["suspicious_tld"] is True

    def test_tk_requires_dot(self):
        assert lexical_features("http://localtk")["suspicious_tld"] is False

    def test_cuttly_is_shortener(self):
        assert lexical_features("https://cutt.ly/abc")["is_shortener"] is True


class TestResolveDomainIp:
    def test_returns_none_on_socket_error(self, monkeypatch):
        monkeypatch.setattr("socket.gethostbyname", MagicMock(side_effect=socket.gaierror("Resolve failed")))
        result = resolve_domain_ip("nonexistent.domain.invalid")
        assert result is None

    def test_returns_none_on_timeout(self, monkeypatch):
        monkeypatch.setattr("socket.gethostbyname", MagicMock(side_effect=socket.timeout(" timed out")))
        result = resolve_domain_ip("timeout.domain.invalid")
        assert result is None


class TestIsIpInRange:
    def test_ip_in_cidr_range(self):
        ip_ranges = {"192.168.1.0/24"}
        assert is_ip_in_ranges("192.168.1.50", ip_ranges) is True

    def test_ip_outside_cidr_range(self):
        ip_ranges = {"192.168.1.0/24"}
        assert is_ip_in_ranges("10.0.0.1", ip_ranges) is False

    def test_exact_ip_match(self):
        ip_ranges = {"192.168.1.100"}
        assert is_ip_in_ranges("192.168.1.100", ip_ranges) is True

    def test_invalid_ip_returns_false(self):
        ip_ranges = {"192.168.1.0/24"}
        assert is_ip_in_ranges("not.an.ip", ip_ranges) is False

    def test_handles_comments_and_blank_lines(self):
        ip_ranges = {"192.168.1.0/24", "# this is a comment", "", "10.0.0.1"}
        assert is_ip_in_ranges("192.168.1.50", ip_ranges) is True
        assert is_ip_in_ranges("10.0.0.1", ip_ranges) is True


class TestLoadFeed:
    def test_missing_file_returns_empty_set(self, tmp_path):
        result = load_feed(str(tmp_path / "nonexistent.txt"))
        assert result == set()


class TestLoadIpRanges:
    def test_missing_file_returns_empty_set(self, tmp_path):
        result = load_ip_ranges(str(tmp_path / "nonexistent.txt"))
        assert result == set()

    def test_loads_with_comments(self, tmp_path):
        content = """# Comment line
192.168.1.0/24
# Another comment
10.0.0.1

"""
        path = tmp_path / "ranges.txt"
        path.write_text(content)
        result = load_ip_ranges(str(path))
        assert result == {"192.168.1.0/24", "10.0.0.1"}


class TestInFeed:
    def test_flags_phishing_domain(self):
        assert in_feed("amende-tn.net") is True

    def test_does_not_flag_official_domain(self):
        assert in_feed("poste.tn") is False

    def test_case_insensitive(self):
        assert in_feed("AMENDE-TN.NET") is True

    def test_with_whitespace(self):
        assert in_feed("  amende-tn.net  ") is True
