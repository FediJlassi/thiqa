# VERIFIED BY HUMAN — do not add domains without checking

BRANDS: dict[str, list[str]] = {
    # Government & Public Agencies
    "ATTT": ["attt.com.tn"],
    "Douanes tunisiennes": ["douane.gov.tn"],
    "Ministry of Finance": ["finances.gov.tn"],
    "e-impots": ["impots.finances.gov.tn"],
    "La Poste Tunisienne": ["poste.tn"],
    "CNAM": ["cnam.nat.tn"],
    "CNSS": ["cnss.tn"],
    "SONEDE": ["sonede.com.tn"],
    "STEG": ["steg.com.tn"],
    "ATI": ["ati.tn"],
    "INPDP": ["inpdp.nat.tn"],
    "TRANSTU": ["transtu.tn"],

    # Banks & Payments
    "BIAT": ["biat.com.tn"],
    "Attijari Bank": ["attijaribank.com.tn"],
    "BNA": ["bna.tn"],
    "STB": ["stb.com.tn"],
    "BH Bank": ["bhbank.tn"],
    "ATB": ["atb.tn"],
    "BTS": ["bts.com.tn"],
    "UBCI": ["ubci.tn"],
    "UIB": ["uib.com.tn"],
    "Amen Bank": ["amenbank.com.tn"],
    "SMT": ["smt-sps.com.tn"],
    "D17": ["d17.tn"],

    # Telecom
    "Ooredoo Tunisia": ["ooredoo.tn"],
    "Orange Tunisia": ["orange.tn"],
    "Tunisie Telecom": ["tunisietelecom.tn"],
    "TOPNET": ["topnet.tn"],
    "Lycamobile": ["lycamobile.tn"],
}

GOV_ALLOWLIST = ("tunisie.gov.tn", "finances.gov.tn")


def register_brand(name: str, domains: list[str]) -> None:
    if not name:
        raise ValueError("Brand name must be non-empty")

    for domain in domains:
        stripped = domain.strip()
        if stripped != domain.lower():
            raise ValueError(f"Domain must be lowercase: {domain}")
        if "." not in stripped:
            raise ValueError(f"Domain must contain a dot: {domain}")
        if " " in stripped:
            raise ValueError(f"Domain must not contain spaces: {domain}")
        if stripped in get_all_official_domains():
            raise ValueError(f"Domain already exists: {domain}")

    BRANDS[name] = domains


def get_all_official_domains() -> set[str]:
    domains = set()
    for domain_list in BRANDS.values():
        domains.update(domain_list)
    return domains
