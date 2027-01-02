import pytest
from detection_v2.brands import BRANDS, GOV_ALLOWLIST, register_brand, get_all_official_domains


def test_all_keys_non_empty():
    for key in BRANDS.keys():
        assert key, "All brand keys must be non-empty"


def test_all_domains_contain_dot_and_no_spaces():
    for brand, domains in BRANDS.items():
        for domain in domains:
            assert "." in domain, f"Domain must contain a dot: {domain} for brand {brand}"
            assert " " not in domain, f"Domain must not contain spaces: {domain} for brand {brand}"


def test_no_duplicate_domains():
    all_domains = []
    for domains in BRANDS.values():
        all_domains.extend(domains)
    
    assert len(all_domains) == len(set(all_domains)), "Duplicate domains found across entities"


def test_register_brand_valid():
    register_brand("Test Brand", ["testbrand.com"])
    
    assert "Test Brand" in BRANDS
    assert "testbrand.com" in BRANDS["Test Brand"]
    
    del BRANDS["Test Brand"]


def test_register_brand_invalid_name():
    with pytest.raises(ValueError, match="non-empty"):
        register_brand("", ["test.com"])


def test_register_brand_invalid_domain_uppercase():
    with pytest.raises(ValueError, match="lowercase"):
        register_brand("Test", ["TEST.COM"])


def test_register_brand_invalid_domain_no_dot():
    with pytest.raises(ValueError, match="contain a dot"):
        register_brand("Test", ["testcom"])


def test_register_brand_invalid_domain_with_spaces():
    with pytest.raises(ValueError, match="spaces"):
        register_brand("Test", ["test domain.com"])


def test_register_brand_duplicate_domain():
    with pytest.raises(ValueError, match="already exists"):
        register_brand("New Brand", ["attt.com.tn"])


def test_get_all_official_domains():
    domains = get_all_official_domains()
    
    assert isinstance(domains, set)
    
    expected_domains = {
        "attt.com.tn", "douane.gov.tn", "finances.gov.tn", "impots.finances.gov.tn",
        "poste.tn", "cnam.nat.tn", "cnss.tn", "sonede.com.tn", "steg.com.tn",
        "ati.tn", "inpdp.nat.tn", "stb.com.tn", "bhbank.tn", "atb.tn", "bts.com.tn",
        "ubci.tn", "uib.com.tn", "amenbank.com.tn", "smt-sps.com.tn", "d17.tn",
        "ooredoo.tn", "orange.tn", "tunisietelecom.tn", "biat.com.tn",
        "attijaribank.com.tn", "bna.tn", "transtu.tn", "topnet.tn",
        "lycamobile.tn"
    }
    
    assert domains == expected_domains
    assert len(domains) == len(expected_domains)


def test_gov_allowlist_is_separate_from_brands():
    assert set(GOV_ALLOWLIST) == {"tunisie.gov.tn", "finances.gov.tn"}
    assert "amende.tn" not in GOV_ALLOWLIST


def test_lycamobile_is_officially_allowlisted():
    assert BRANDS["Lycamobile"] == ["lycamobile.tn"]

    official_domains = get_all_official_domains()
    assert "lycamobile.tn" in official_domains
    assert "www.lycamobile.tn" not in official_domains
    assert "www.lycamobile.tn".endswith("." + "lycamobile.tn")

    assert "lycamobile-tn.info" not in official_domains
    assert "lycanthropy.org" not in official_domains
    assert "calyca.com" not in official_domains
