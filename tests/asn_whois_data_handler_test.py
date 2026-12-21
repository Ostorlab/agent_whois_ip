"""Unittests for the whois of an ASN."""

import logging
from typing import Any
from unittest import mock

import pytest
from pytest_mock import plugin

from agent import asn_whois_data_handler


def testPrepareAsnWhoisMessageData_whenRecordHasCountry_setsCountryCode(
    apnic_rdap_record: dict[str, Any],
) -> None:
    data = asn_whois_data_handler.prepare_asn_whois_message_data(
        "4134", apnic_rdap_record
    )

    assert data == {
        "asn": "4134",
        "name": "CHINANET-BACKBONE",
        "country_code": "CN",
        "registry": "apnic",
        "allocated_date": "2008-09-04",
        "updated_date": "2021-06-15",
        "rdap_url": "https://rdap.apnic.net/autnum/4134",
    }


def testGetAsnRecord_whenRegistryDoesNotKnowTheAsn_returnsNone(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("requests.get", return_value=mock.Mock(status_code=404))

    assert asn_whois_data_handler.get_asn_record("4242424242") is None


def testPrepareAsnWhoisMessageData_whenRecordComesFromRegistroBr_setsLacnicRegistry() -> (
    None
):
    record = {
        "name": "ASN28573",
        "country": "BR",
        "links": [{"rel": "self", "href": "https://rdap.registro.br/autnum/28573"}],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("28573", record)

    assert data["registry"] == "lacnic"
    assert data["country_code"] == "BR"


def testPrepareAsnWhoisMessageData_whenRecordHasNullLists_skipsThem() -> None:
    record = {
        "name": "EXAMPLE",
        "events": None,
        "links": None,
        "entities": [{"roles": None}, {"roles": ["registrant"], "vcardArray": None}],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data == {"asn": "64500", "name": "EXAMPLE"}


def _registrant_record(fn: str, kind: str, address_label: str) -> dict[str, Any]:
    """RDAP autnum record without `country`, like ARIN and RIPE ones."""
    return {
        "name": "EXAMPLE",
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", fn],
                        [
                            "adr",
                            {"label": address_label},
                            "text",
                            ["", "", "", "", "", "", ""],
                        ],
                        ["kind", {}, "text", kind],
                    ],
                ],
            }
        ],
    }


def testPrepareAsnWhoisMessageData_whenRecordHasNoCountry_setsCountryCodeFromRegistrantAddress() -> (
    None
):
    record = _registrant_record(
        "Google LLC",
        "org",
        "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States",
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("15169", record)

    assert data["country_code"] == "US"


def testPrepareAsnWhoisMessageData_whenRegistrantCountryIsUppercase_setsCountryCode() -> (
    None
):
    record = _registrant_record(
        "Reseaux IP Europeens Network Coordination Centre (RIPE NCC)",
        "org",
        "Stationsplein 11\n1012 AB\nAmsterdam\nNETHERLANDS",
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("3333", record)

    assert data["country_code"] == "NL"


def testPrepareAsnWhoisMessageData_whenRegistrantCountryIsLegacyName_setsCountryCode() -> (
    None
):
    record = _registrant_record(
        "Example Turkish Org",
        "org",
        "Example Street 1\n34000\nIstanbul\nTURKEY",
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("215900", record)

    assert data["country_code"] == "TR"


def testPrepareAsnWhoisMessageData_whenRegistrantCountryIsUnknown_skipsCountryCode() -> (
    None
):
    record = _registrant_record("Example Org", "org", "Somewhere\nAtlantis")

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert "country_code" not in data


def _maintainer_entity(handle: str) -> dict[str, Any]:
    """RIPE maintainer account listed as a registrant, without an address."""
    return {
        "roles": ["registrant"],
        "vcardArray": [
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", handle],
                ["kind", {}, "text", "individual"],
            ],
        ],
    }


def testPrepareAsnWhoisMessageData_whenMaintainerIsListedBeforeHolder_setsHolderOrgAndCountry() -> (
    None
):
    record = _registrant_record(
        "Example Org", "org", "Stationsplein 11\n1012 AB\nAmsterdam\nNETHERLANDS"
    )
    record["entities"].insert(0, _maintainer_entity("EXAMPLE-MNT"))

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["org"] == "Example Org"
    assert data["country_code"] == "NL"


def testPrepareAsnWhoisMessageData_whenNoRegistrantHasAddress_setsFirstRegistrantOrg() -> (
    None
):
    record = {
        "name": "EXAMPLE",
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Org"],
                        ["kind", {}, "text", "org"],
                    ],
                ],
            }
        ],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["org"] == "Example Org"
    assert "country_code" not in data


def _contact_entity(
    roles: list[str], label: str | None, structured: Any
) -> dict[str, Any]:
    """Non-registrant entity with one address."""
    properties = {} if label is None else {"label": label}
    return {
        "roles": roles,
        "vcardArray": [
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Example Contact"],
                ["adr", properties, "text", structured],
            ],
        ],
    }


def testPrepareAsnWhoisMessageData_whenRegistrantHasNoCountry_setsCountryCodeFromContactEntity(
    afrinic_rdap_record: dict[str, Any],
) -> None:
    data = asn_whois_data_handler.prepare_asn_whois_message_data(
        "3741", afrinic_rdap_record
    )

    assert data == {
        "asn": "3741",
        "name": "IZ-ADMIN-ZA",
        "org": "Dimension Data",
        "country_code": "ZA",
        "allocated_date": "1994-05-31",
        "updated_date": "2022-10-04",
        "rdap_url": "https://rdap.afrinic.net/rdap/autnum/3741",
        "registry": "afrinic",
    }


def testPrepareAsnWhoisMessageData_whenCountryIsEmpty_setsCountryCodeFromRegistrantAddress() -> (
    None
):
    record = _registrant_record(
        "Example Org", "org", "Stationsplein 11\n1012 AB\nAmsterdam\nNETHERLANDS"
    )
    record["country"] = ""

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["country_code"] == "NL"


@pytest.mark.parametrize("country", ["", "   ", None])
def testPrepareAsnWhoisMessageData_whenCountryIsBlankAndNoAddress_skipsCountryCode(
    country: str | None,
) -> None:
    record: dict[str, Any] = {"name": "EXAMPLE", "country": country, "entities": []}

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert "country_code" not in data


@pytest.mark.parametrize(
    ("label", "structured", "expected"),
    [
        (None, ["", "", "", "", "", "", "South Africa"], "ZA"),
        ("Somewhere\nAtlantis", ["", "", "", "", "", "", "NL"], "NL"),
        ("Somewhere\nAtlantis", ["", "", "Street", "City", "CA"], None),
        ("Somewhere\nAtlantis", "not a list", None),
    ],
)
def testPrepareAsnWhoisMessageData_whenLabelHasNoCountry_usesStructuredAddress(
    label: str | None, structured: Any, expected: str | None
) -> None:
    record: dict[str, Any] = {
        "name": "EXAMPLE",
        "entities": [_contact_entity(["registrant"], label, structured)],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data.get("country_code") == expected


def testPrepareAsnWhoisMessageData_whenAbuseEntityHasLegacyCountry_setsCountryCode() -> (
    None
):
    record = _registrant_record("Example Org", "org", "Somewhere\nAtlantis")
    record["entities"].append(
        _contact_entity(["abuse"], "Example Street\nMbabane\nSWAZILAND", [])
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["country_code"] == "SZ"


def testPrepareAsnWhoisMessageData_whenRegistrantAndContactHaveCountry_keepsRegistrantCountry() -> (
    None
):
    record = _registrant_record(
        "Example Org", "org", "Stationsplein 11\nAmsterdam\nNETHERLANDS"
    )
    record["entities"].insert(
        0, _contact_entity(["technical"], "Example Street\nSouth Africa", [])
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["country_code"] == "NL"


def testPrepareAsnWhoisMessageData_whenCountryAndContactHaveCountry_keepsCountry() -> (
    None
):
    record = {
        "name": "EXAMPLE",
        "country": "NL",
        "entities": [
            _contact_entity(["technical"], "Example Street\nSouth Africa", [])
        ],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["country_code"] == "NL"


def testPrepareAsnWhoisMessageData_whenNoEntityAddressResolves_skipsCountryCode() -> (
    None
):
    record = _registrant_record("Example Org", "org", "Somewhere\nAtlantis")
    record["entities"].append(
        _contact_entity(["technical"], "Example Street\nAfrica", ["", "", "", "JHB"])
    )

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert "country_code" not in data


def testPrepareAsnWhoisMessageData_whenContactAddressIsUnknown_logsNothingAtInfo(
    caplog: pytest.LogCaptureFixture,
) -> None:
    record = _registrant_record("Example Org", "org", "Somewhere\nAtlantis")
    record["entities"].append(
        _contact_entity(["technical"], "Jane Doe, 1 Main Street", ["", "", "", "JHB"])
    )
    caplog.set_level(logging.INFO, logger=asn_whois_data_handler.logger.name)

    asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert [r for r in caplog.records if r.levelno >= logging.INFO] == []


def testPrepareAsnWhoisMessageData_whenCountryIsPadded_setsStrippedCountryCode() -> (
    None
):
    record: dict[str, Any] = {"name": "EXAMPLE", "country": " CN ", "entities": []}

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["country_code"] == "CN"


def testPrepareAsnWhoisMessageData_whenRegistrantAddressIsUnknown_looksItUpOnce(
    mocker: plugin.MockerFixture,
) -> None:
    record = _registrant_record("Example Org", "org", "Somewhere\nAtlantis")
    lookup = mocker.patch("pycountry.countries.lookup", side_effect=LookupError)

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert "country_code" not in data
    lookup.assert_called_once_with("Atlantis")


@pytest.mark.parametrize("registration_date", ["1970-01-01T00:00:00Z", "1970-01-01"])
def testPrepareAsnWhoisMessageData_whenRegistrationDateIsEpoch_skipsAllocatedDate(
    registration_date: str,
) -> None:
    record = {
        "name": "RIPE-EXAMPLE",
        "events": [
            {"eventAction": "registration", "eventDate": registration_date},
            {"eventAction": "last changed", "eventDate": "2026-05-12T11:18:02Z"},
        ],
        "links": [{"rel": "self", "href": "https://rdap.db.ripe.net/autnum/8966"}],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("8966", record)

    assert "allocated_date" not in data
    assert data["updated_date"] == "2026-05-12"
    assert data["name"] == "RIPE-EXAMPLE"
    assert data["registry"] == "ripencc"
    assert data["rdap_url"] == "https://rdap.db.ripe.net/autnum/8966"


@pytest.mark.parametrize("registration_date", ["", "   "])
def testPrepareAsnWhoisMessageData_whenRegistrationDateIsEmpty_skipsAllocatedDate(
    registration_date: str,
) -> None:
    record = {
        "name": "EXAMPLE",
        "events": [{"eventAction": "registration", "eventDate": registration_date}],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert "allocated_date" not in data


@pytest.mark.parametrize(
    ("registration_date", "expected_date"),
    [
        ("2010-07-14T18:35:57-04:00", "2010-07-14"),
        ("1970-01-02T00:00:00Z", "1970-01-02"),
    ],
)
def testPrepareAsnWhoisMessageData_whenRegistrationDateIsSet_keepsAllocatedDate(
    registration_date: str, expected_date: str
) -> None:
    record = {
        "name": "EXAMPLE",
        "events": [{"eventAction": "registration", "eventDate": registration_date}],
    }

    data = asn_whois_data_handler.prepare_asn_whois_message_data("64500", record)

    assert data["allocated_date"] == expected_date
