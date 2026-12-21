"""Pytest fixture for the WhoisIP agent."""

import ipaddress
import json
import pathlib
from typing import Any
from unittest import mock

import pytest
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions
from pytest_mock import plugin

from agent import whois_ip_agent


@pytest.fixture
def scan_message_ipv4() -> message.Message:
    """Creates a dummy message of IPv4 asset."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "8.8.8.8", "version": 4}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_ipv4_mask() -> message.Message:
    """Creates a dummy message of IPv4 asset."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "8.8.8.0", "version": 4, "mask": "30"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_ipv4_mask_2() -> message.Message:
    """Creates a dummy message of IPv4 asset."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "8.8.8.0", "version": 4, "mask": "31"}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_ipv6() -> message.Message:
    """Creates a dummy message of IPv6 asset."""
    selector = "v3.asset.ip.v6"
    msg_data = {"host": "2a00:1450:4006:80e::200e", "version": 6}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_dns_resolver_record() -> message.Message:
    """Creates a dummy message of dns_record asset."""
    selector = "v3.asset.domain_name.dns_record"
    msg_data = {
        "name": "ostorlab.co",
        "record": "resolver",
        "values": ["8.8.8.8", "8.8.8.9", "8.8.8.10"],
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def scan_message_dns_aaaa_record() -> message.Message:
    """Creates a dummy message of dns_record asset."""
    selector = "v3.asset.domain_name.dns_record"
    msg_data = {
        "name": "ostorlab.co",
        "record": "aaaa",
        "values": [
            "2a05:d014:275:cb00:ec0d:12e2:df27:aa60",
            "2a03:b0c0:3:d0::d23:4001",
        ],
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def test_agent() -> whois_ip_agent.WhoisIPAgent:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/whois_ip",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[],
            healthcheck_port=0,
        )
        return whois_ip_agent.WhoisIPAgent(definition, settings)


@pytest.fixture
def whois_ip_agent_with_scope_arg(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whois_ip_agent.WhoisIPAgent:
    """WhoisIP Agent fixture with domain scope regex argument for testing purposes."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/whois_ip",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                definitions.Arg(
                    name="scope_domain_regex",
                    type="string",
                    value=json.dumps(".*ostorlab.co").encode(),
                ),
            ],
            healthcheck_port=0,
        )
        return whois_ip_agent.WhoisIPAgent(definition, settings)


@pytest.fixture
def whois_ip_agent_with_rdap_reuse(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whois_ip_agent.WhoisIPAgent:
    """WhoisIP Agent fixture that reuses RDAP records within a /24 (/48)."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/whois_ip",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                definitions.Arg(
                    name="reuse_rdap_record_within_network",
                    type="boolean",
                    value=json.dumps(True).encode(),
                ),
            ],
            healthcheck_port=0,
        )
        return whois_ip_agent.WhoisIPAgent(definition, settings)


@pytest.fixture
def redis_set_mock(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> mock.MagicMock:
    """Mocks the Redis SET of the agent to write in the persist mock storage."""

    def _set(key: str, value: str, ex: int) -> bool:
        agent_persist_mock[key] = value.encode()
        return True

    return mocker.patch.object(
        whois_ip_agent_with_rdap_reuse._redis_client, "set", side_effect=_set
    )


@pytest.fixture
def asn_lookup_mock(mocker: plugin.MockerFixture) -> mock.MagicMock:
    """Mocks the ASN lookup, the asn_cidr is the /20 (/32) routed prefix of the IP."""

    def _get_asn_record(host: str) -> dict[str, Any]:
        if ":" in host:
            asn_cidr = ipaddress.ip_network(f"{host}/32", strict=False)
        else:
            asn_cidr = ipaddress.ip_network(f"{host}/20", strict=False)
        return {
            "asn": "13335",
            "asn_cidr": str(asn_cidr),
            "asn_country_code": "US",
            "asn_date": "2010-07-14",
            "asn_description": "CLOUDFLARENET, US",
            "asn_registry": "arin",
        }

    return mocker.patch(
        "agent.whois_ip_agent._get_asn_record", side_effect=_get_asn_record
    )


def _rdap_record(cidr: str, start_address: str, end_address: str) -> dict[str, Any]:
    return {
        "query": start_address,
        "entities": ["CLOUD14"],
        "network": {
            "cidr": cidr,
            "handle": f"NET-{cidr}",
            "name": "CLOUDFLARENET",
            "parent_handle": "NET-172-0-0-0-0",
            "start_address": start_address,
            "end_address": end_address,
            "country": None,
            "remarks": None,
        },
        "objects": {
            "CLOUD14": {
                "handle": "CLOUD14",
                "roles": ["registrant"],
                "contact": {
                    "name": "Cloudflare, Inc.",
                    "kind": "org",
                    "address": [
                        {
                            "type": None,
                            "value": "101 Townsend Street\nSan Francisco\nCA\n94107\nUnited States",
                        }
                    ],
                    "phone": None,
                    "email": None,
                },
                "events": None,
            }
        },
    }


@pytest.fixture
def rdap_lookup_mock(mocker: plugin.MockerFixture) -> mock.MagicMock:
    """Mocks the RDAP query with a /13 registry network."""
    return mocker.patch(
        "agent.whois_ip_agent._get_rdap_record",
        return_value=_rdap_record("172.64.0.0/13", "172.64.0.0", "172.71.255.255"),
    )


@pytest.fixture
def rdap_lookup_mock_sub_block(mocker: plugin.MockerFixture) -> mock.MagicMock:
    """Mocks the RDAP query with a /29 registry network reassigned to a customer."""
    return mocker.patch(
        "agent.whois_ip_agent._get_rdap_record",
        return_value=_rdap_record("203.0.113.8/29", "203.0.113.8", "203.0.113.15"),
    )


@pytest.fixture
def rdap_lookup_mock_ipv6(mocker: plugin.MockerFixture) -> mock.MagicMock:
    """Mocks the RDAP query with a /32 IPv6 registry network."""
    return mocker.patch(
        "agent.whois_ip_agent._get_rdap_record",
        return_value=_rdap_record(
            "2606:4700::/32", "2606:4700::", "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff"
        ),
    )


@pytest.fixture()
def scan_message_ipv4_with_mask8() -> message.Message:
    """Creates a message of type v3.asset.ip.v4 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "192.168.1.17", "mask": "8", "version": 4}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv4_with_mask16() -> message.Message:
    """Creates a message of type v3.asset.ip.v4 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "192.168.1.17", "mask": "16", "version": 4}
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv6_with_mask64() -> message.Message:
    """Creates a message of type v3.asset.ip.v6 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v6"
    msg_data = {
        "host": "2001:db8:3333:4444:5555:6666:7777:8888",
        "mask": "64",
        "version": 6,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv6_with_mask112() -> message.Message:
    """Creates a message of type v3.asset.ip.v6 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v6"
    msg_data = {
        "host": "2001:db8:3333:4444:5555:6666:7777:8888",
        "mask": "112",
        "version": 6,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv_with_incorrect_version() -> message.Message:
    """Creates a message of type v3.asset.ip with an incorrect version."""
    selector = "v3.asset.ip"
    msg_data = {
        "host": "0.0.0.0",
        "mask": "32",
        "version": 5,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_global_ipv4_with_mask32() -> message.Message:
    """Creates a message of type v3.asset.ip with global IP address"""
    selector = "v3.asset.ip"
    msg_data = {
        "host": "41.0.0.0",
        "mask": "32",
        "version": 4,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def mock_whois_lookup(mocker: Any) -> None:
    """Mocks the rdap lookup to avoid live network requests."""

    def _mock_get_whois_record(host: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if ":" in host:
            return {
                "asn_country_code": "IE",
                "asn": "15169",
                "asn_date": "2009-10-05",
                "asn_cidr": "2a00:1450::/32",
                "asn_description": "GOOGLE, US",
                "asn_registry": "ripencc",
                "objects": {
                    "GOOG1-RIPE": {
                        "contact": {
                            "address": [
                                {
                                    "value": "Google Ireland Limited BARROW STREET 1ST & 2ND FLOOR 4 DUBLIN IRELAND"
                                }
                            ],
                            "kind": "group",
                            "name": "Google Ireland Limited",
                        },
                        "handle": "GOOG1-RIPE",
                    },
                    "MNT-GOOG-PROD": {
                        "contact": {
                            "kind": "individual",
                            "name": "MNT-GOOG-PROD",
                            "address": None,
                        },
                        "handle": "MNT-GOOG-PROD",
                    },
                    "AR15518-RIPE": {
                        "contact": {
                            "address": [
                                {
                                    "value": "Google Inc. PO BOX 369 CA 94041 Mountain View United States"
                                }
                            ],
                            "kind": "group",
                            "name": "Abuse-C Role",
                        },
                        "handle": "AR15518-RIPE",
                    },
                },
                "network": {
                    "cidr": "2a00:1450:4000::/37",
                    "handle": "2a00:1450:4000::/37",
                    "name": "IE-GOOGLE-2a00-1450-4000-1",
                    "parent_handle": "2a00:1450::/29",
                },
            }
        else:
            return {
                "asn_country_code": "US",
                "asn_date": "2023-12-28",
                "asn_cidr": "8.8.8.0/24",
                "asn_description": "GOOGLE, US",
                "asn": "15169",
                "asn_registry": "arin",
                "objects": {
                    "GOGL": {
                        "contact": {
                            "address": [
                                {
                                    "value": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"
                                }
                            ],
                            "kind": "org",
                            "name": "Google LLC",
                        },
                        "handle": "GOGL",
                    }
                },
                "network": {
                    "cidr": "8.8.8.0/24",
                    "handle": "NET-8-8-8-0-2",
                    "name": "GOGL",
                    "parent_handle": "NET-8-0-0-0-0",
                },
            }

    mocker.patch(
        "agent.whois_ip_agent._get_whois_record", side_effect=_mock_get_whois_record
    )


@pytest.fixture
def scan_message_asn() -> message.Message:
    """Creates a dummy message of ASN asset."""
    return message.Message.from_data("v3.asset.asn", data={"asn": "15169"})


@pytest.fixture
def arin_rdap_record() -> dict[str, Any]:
    """RDAP autnum record of AS15169, from ARIN."""
    return {
        "objectClassName": "autnum",
        "handle": "AS15169",
        "name": "GOOGLE",
        "port43": "whois.arin.net",
        "events": [
            {"eventAction": "last changed", "eventDate": "2012-02-24T09:44:34-05:00"},
            {"eventAction": "registration", "eventDate": "2000-03-30T00:00:00-05:00"},
        ],
        "links": [
            {
                "rel": "self",
                "href": "https://rdap.arin.net/registry/autnum/15169",
            }
        ],
        "entities": [
            {
                "roles": ["technical"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]],
            },
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"]],
                ],
            },
        ],
    }


@pytest.fixture
def apnic_rdap_record() -> dict[str, Any]:
    """RDAP autnum record of AS4134, from APNIC."""
    return {
        "objectClassName": "autnum",
        "handle": "AS4134",
        "name": "CHINANET-BACKBONE",
        "country": "CN",
        "port43": "whois.apnic.net",
        "events": [
            {"eventAction": "registration", "eventDate": "2008-09-04T06:40:34Z"},
            {"eventAction": "last changed", "eventDate": "2021-06-15T08:05:05Z"},
        ],
        "links": [{"rel": "self", "href": "https://rdap.apnic.net/autnum/4134"}],
        "entities": [
            {
                "roles": ["abuse"],
                "vcardArray": ["vcard", [["fn", {}, "text", "IRT-CHINANET-CN"]]],
            }
        ],
    }


def _afrinic_contact_entity(
    handle: str, roles: list[str], address_label: str
) -> dict[str, Any]:
    """AFRINIC contact entity with a free-form address label."""
    return {
        "roles": roles,
        "vcardArray": [
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", handle],
                ["adr", {"label": address_label}, "text", ["", "", "", "", "", "", ""]],
            ],
        ],
    }


@pytest.fixture
def afrinic_rdap_record() -> dict[str, Any]:
    """RDAP autnum record of AS3741, from AFRINIC, trimmed.

    It has no `country` and the registrant address has no country: the country is only
    written in the address of the first administrative and technical contact.
    """
    return {
        "objectClassName": "autnum",
        "handle": "AS3741",
        "name": "IZ-ADMIN-ZA",
        "port43": "whois.afrinic.net",
        "events": [
            {"eventAction": "registration", "eventDate": "1994-05-31T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2022-10-04T09:12:41Z"},
        ],
        "links": [{"rel": "self", "href": "https://rdap.afrinic.net/rdap/autnum/3741"}],
        "entities": [
            _afrinic_contact_entity(
                "EK43-AFRINIC",
                ["administrative", "technical"],
                "The Campus,\n57 Sloane St,\nBryanston\nJohannesburg\nSouth Africa",
            ),
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Dimension Data"],
                        [
                            "adr",
                            {
                                "label": "The Campus,\n57 Sloane St,\nBryanston\nJohannesburg 2021"
                            },
                            "text",
                            [
                                "The Campus,",
                                "57 Sloane St,",
                                "Bryanston",
                                "Johannesburg 2021",
                                "",
                                "",
                                "",
                            ],
                        ],
                        ["kind", {}, "text", "org"],
                    ],
                ],
            },
            _afrinic_contact_entity(
                "AB1-AFRINIC", ["administrative", "technical"], "Example Street\nAfrica"
            ),
        ],
    }
