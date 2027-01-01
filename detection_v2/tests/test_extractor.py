import pytest
from detection_v2.extractor import extract_urls, normalize_domain, looks_homoglyph


def test_arabizi_text_with_url():
    body = "votre compte http://example.com est bloqué"
    urls = extract_urls(body)
    assert "http://example.com" in urls


def test_no_space_url():
    body = "votre comptehttp://example.com/is/link"
    urls = extract_urls(body)
    assert "http://example.com/is/link" in urls


def test_www_prefix():
    body = "visitez www.example.org pour plus d'infos"
    urls = extract_urls(body)
    assert "http://www.example.org" in urls


def test_punycode_domain():
    body = "サイト http://xn--p8j9a0b8a.xn--q9jyb4r.com"
    urls = extract_urls(body)
    assert "http://xn--p8j9a0b8a.xn--q9jyb4r.com" in urls
    normalized = normalize_domain("http://xn--p8j9a0b8a.xn--q9jyb4r.com")
    assert normalized


def test_shortener_bit_ly():
    body = "cliquez sur bit.ly/redirect"
    urls = extract_urls(body)
    assert "http://bit.ly/redirect" in urls


def test_shortener_tinyurl():
    body = "lien tinyurl.com/sample"
    urls = extract_urls(body)
    assert "http://tinyurl.com/sample" in urls


def test_shortener_t_co():
    body = "url t.co/abc123"
    urls = extract_urls(body)
    assert "http://t.co/abc123" in urls


def test_shortener_goo_gl():
    body = "raccourci goo.gl/xyz"
    urls = extract_urls(body)
    assert "http://goo.gl/xyz" in urls


def test_shortener_cutt_ly():
    body = "url cutt.ly/link123"
    urls = extract_urls(body)
    assert "http://cutt.ly/link123" in urls


def test_ip_address_host():
    body = "server 192.168.1.1 accessible"
    urls = extract_urls(body)
    assert "http://192.168.1.1" in urls


def test_ip_with_path():
    body = "url http://10.0.0.1/admin"
    urls = extract_urls(body)
    assert "http://10.0.0.1/admin" in urls


def test_plain_text_no_urls():
    body = "Ceci est un message sans lien"
    urls = extract_urls(body)
    assert urls == []


def test_multiple_urls():
    body = "Site 1: example.com et Site 2: test.org ou bit.ly/abc"
    urls = extract_urls(body)
    assert len(urls) == 3
    assert "http://example.com" in urls
    assert "http://test.org" in urls
    assert "http://bit.ly/abc" in urls


def test_http_and_https():
    body = "http:// insecure.com et https:// secure.com"
    urls = extract_urls(body)
    assert "http://insecure.com" in urls
    assert "http://secure.com" in urls


def test_normalize_domain_with_scheme():
    assert normalize_domain("https://www.Example.COM/path") == "example.com"


def test_normalize_domain_with_www():
    assert normalize_domain("www.test.org") == "test.org"


def test_normalize_domain_no_www():
    assert normalize_domain("example.com") == "example.com"


def test_normalize_domain_punycode():
    result = normalize_domain("http://xn--p8j9a0b8a.xn--q9jyb4r.com")
    assert result


def test_homoglyph_cyrillic_true():
    assert looks_homoglyph("еxamplе.com") is True


def test_homoglyph_plain_false():
    assert looks_homoglyph("example.com") is False


def test_homoglyph_greek_true():
    assert looks_homoglyph("еxamрle.com") is True


def test_homoglyph_mixed_false():
    assert looks_homoglyph("examp1e.com") is False
