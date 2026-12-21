"""Helper module for the whois record of an ASN, read from RDAP autnum."""

import logging
import urllib.parse
from typing import Any

import pycountry
import requests
import tenacity

logger = logging.getLogger(__name__)

RDAP_AUTNUM_URL = "https://rdap.org/autnum/{asn}"
REQUEST_TIMEOUT = 30
MAX_RETRY_ATTEMPTS = 2
WAIT_BETWEEN_RETRY = 3
EPOCH_DATE = "1970-01-01"
# Same registry names as the IP whois messages (ipwhois `asn_registry`), keyed by the
# domain of the RDAP server that answered. registro.br is the Brazilian registry under LACNIC.
REGISTRIES = {
    "arin.net": "arin",
    "ripe.net": "ripencc",
    "apnic.net": "apnic",
    "lacnic.net": "lacnic",
    "registro.br": "lacnic",
    "afrinic.net": "afrinic",
}
# Former country names still written in registry records that pycountry no longer resolves,
# e.g. RIPE writes `TURKEY` while pycountry names it `Türkiye`.
LEGACY_COUNTRY_CODES = {
    "TURKEY": "TR",
    "SWAZILAND": "SZ",
    "MACEDONIA": "MK",
    "CAPE VERDE": "CV",
}


class Error(Exception):
    """Base exception of the ASN whois lookup."""


class RetryableRDAPError(Error):
    """RDAP server error or rate limit, worth retrying."""


@tenacity.retry(
    stop=tenacity.stop_after_attempt(MAX_RETRY_ATTEMPTS),
    wait=tenacity.wait_fixed(WAIT_BETWEEN_RETRY),
    retry=tenacity.retry_if_exception_type(
        (requests.ConnectionError, requests.Timeout, RetryableRDAPError)
    ),
    reraise=True,
)
def get_asn_record(asn: str) -> dict[str, Any] | None:
    """RDAP autnum record of `asn`, or None if no registry knows it.

    rdap.org redirects to the RDAP server of the registry that holds the ASN.
    """
    response = requests.get(RDAP_AUTNUM_URL.format(asn=asn), timeout=REQUEST_TIMEOUT)
    if response.status_code == 404:
        return None
    if response.status_code == 429 or response.status_code >= 500:
        raise RetryableRDAPError(f"RDAP answered {response.status_code} for AS{asn}")
    response.raise_for_status()
    record: dict[str, Any] = response.json()
    return record


def prepare_asn_whois_message_data(asn: str, record: dict[str, Any]) -> dict[str, Any]:
    """Prepares data of the `v3.asset.asn.whois` message.

    Personal contacts are left out: the message links to the full record with `rdap_url`.

    Args:
        asn: ASN without the `AS` prefix, e.g. `15169`.
        record: RDAP autnum record.

    Returns:
        Dict whois message.
    """
    whois_message: dict[str, Any] = {"asn": asn}
    if record.get("name") is not None:
        whois_message["name"] = record["name"]
    org = _registrant_name(record)
    if org is not None:
        whois_message["org"] = org
    country_code = _country_code(record)
    if country_code is not None:
        whois_message["country_code"] = country_code
    events = {
        event.get("eventAction"): event.get("eventDate")
        for event in _list_field(record, "events")
    }
    registration_date = events.get("registration")
    if registration_date is not None:
        registration_date = registration_date.strip()
        # RIPE writes the Unix epoch when the registration date is unknown.
        if (
            registration_date != ""
            and registration_date.startswith(EPOCH_DATE) is False
        ):
            whois_message["allocated_date"] = registration_date[:10]
    if events.get("last changed") is not None:
        whois_message["updated_date"] = events["last changed"][:10]
    rdap_url = next(
        (
            link.get("href")
            for link in _list_field(record, "links")
            if link.get("rel") == "self"
        ),
        None,
    )
    if rdap_url is not None:
        whois_message["rdap_url"] = rdap_url
        registry = _registry(rdap_url)
        if registry is not None:
            whois_message["registry"] = registry
    return whois_message


def _registry(rdap_url: str) -> str | None:
    """Registry holding the ASN, from the host of its RDAP record."""
    host = urllib.parse.urlparse(rdap_url).hostname
    if host is None:
        return None
    for domain, registry in REGISTRIES.items():
        if host == domain or host.endswith(f".{domain}"):
            return registry
    return None


def _registrant_name(record: dict[str, Any]) -> str | None:
    """Name of the registrant organisation, from its vCard `fn`."""
    for field in _registrant_vcard(record):
        if len(field) > 3 and field[0] == "fn":
            name: str = field[3]
            return name
    return None


def _country_code(record: dict[str, Any]) -> str | None:
    """Country code of the ASN, from the first source of the record that has one.

    Sources, in order: the top-level `country`, the registrant address, then the address of
    the other entities. ARIN and RIPE records have no `country`, and AFRINIC registrants
    may have no country in their address while a contact has one.
    """
    country = record.get("country")
    if isinstance(country, str) and country.strip() != "":
        return country.strip()
    registrant_vcard = _registrant_vcard(record)
    vcards = [registrant_vcard]
    for entity in _list_field(record, "entities"):
        vcard = _list_field(entity, "vcardArray")
        if (
            len(vcard) >= 2
            and vcard[1] is not None
            and vcard[1] is not registrant_vcard
        ):
            vcards.append(vcard[1])
    for properties in vcards:
        country_code = _vcard_country_code(properties)
        if country_code is not None:
            return country_code
    return None


def _vcard_country_code(properties: list[Any]) -> str | None:
    """Country code of the vCard addresses.

    The country is the last line of the `label`, e.g. `United States` or `NETHERLANDS`, or
    else the country component of the structured address, index 6 of its 7 components per
    RFC 6350. A structured address of another length has no reliable country.
    """
    for field in properties:
        if len(field) < 2 or field[0] != "adr" or isinstance(field[1], dict) is False:
            continue
        candidates = []
        label = field[1].get("label")
        if isinstance(label, str) and label.strip() != "":
            candidates.append(label.strip().splitlines()[-1])
        if len(field) > 3 and isinstance(field[3], list) and len(field[3]) == 7:
            candidates.append(field[3][6])
        for candidate in candidates:
            if isinstance(candidate, str) is False or candidate.strip() == "":
                continue
            country_code = _resolve_country_code(candidate.strip())
            if country_code is not None:
                return country_code
    return None


def _resolve_country_code(country_name: str) -> str | None:
    """ISO alpha-2 code of a country name or code, None when it is unknown."""
    try:
        country: Any = pycountry.countries.lookup(country_name)
    except LookupError:
        legacy_country_code = LEGACY_COUNTRY_CODES.get(country_name.upper())
        if legacy_country_code is None:
            logger.debug("unknown country %s", country_name)
        return legacy_country_code
    country_code: str = country.alpha_2
    return country_code


def _registrant_vcard(record: dict[str, Any]) -> list[Any]:
    """vCard properties of the registrant holding the ASN, empty when the record has none.

    RIPE also lists the maintainer accounts of the record as registrants, often before the
    holder, e.g. `COGENT-HM-MNT`. They have no address while the holder has one, so the first
    registrant with an address is picked, and the first registrant when none has one.
    """
    registrants: list[list[Any]] = []
    for entity in _list_field(record, "entities"):
        if "registrant" not in _list_field(entity, "roles"):
            continue
        vcard = _list_field(entity, "vcardArray")
        if len(vcard) < 2 or vcard[1] is None:
            continue
        registrants.append(vcard[1])
    for properties in registrants:
        if any(len(field) > 0 and field[0] == "adr" for field in properties):
            return properties
    if len(registrants) == 0:
        return []
    return registrants[0]


def _list_field(data: dict[str, Any], key: str) -> list[Any]:
    """List value of `key`, empty when the key is missing or null."""
    value: list[Any] | None = data.get(key)
    if value is None:
        return []
    return value
