"""Unittests for WhoisIP agent."""

import json
from typing import Any
from unittest import mock

import ipwhois
import pytest
import tenacity
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import asn_whois_data_handler
from agent import whois_ip_agent


def testAgentWhoisIP_whenIPv4Target_returnsWhoisRecord(
    scan_message_ipv4: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Test collecting whois of an IPv4 address."""
    test_agent.process(scan_message_ipv4)
    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.asset.ip.v4.whois"
    assert agent_mock[0].data == {
        "asn_cidr": "8.8.8.0/24",
        "asn_country_code": "US",
        "asn_date": "2023-12-28",
        "asn_description": "GOOGLE, US",
        "asn_number": 15169,
        "asn_registry": "arin",
        "entities": [
            {
                "contact": {
                    "address": "1600 Amphitheatre Parkway\n"
                    "Mountain View\n"
                    "CA\n"
                    "94043\n"
                    "United States",
                    "kind": "org",
                    "name": "Google LLC",
                },
                "name": "GOGL",
            }
        ],
        "host": "8.8.8.8",
        "mask": "32",
        "network": {
            "cidr": "8.8.8.0/24",
            "handle": "NET-8-8-8-0-2",
            "name": "GOGL",
            "parent_handle": "NET-8-0-0-0-0",
        },
        "version": 4,
    }


def testAgentWhoisIP_whenIPv6Target_returnsWhoisRecord(
    scan_message_ipv6: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Test collecting whois of an IPv6 address."""
    test_agent.process(scan_message_ipv6)
    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.asset.ip.v6.whois"
    assert agent_mock[0].data == {
        "asn_cidr": "2a00:1450::/32",
        "asn_country_code": "IE",
        "asn_number": 15169,
        "asn_date": "2009-10-05",
        "asn_description": "GOOGLE, US",
        "asn_registry": "ripencc",
        "entities": [
            {
                "contact": {
                    "address": "Google Ireland Limited BARROW STREET "
                    "1ST & 2ND FLOOR 4 DUBLIN IRELAND",
                    "kind": "group",
                    "name": "Google Ireland Limited",
                },
                "name": "GOOG1-RIPE",
            },
            {
                "contact": {"kind": "individual", "name": "MNT-GOOG-PROD"},
                "name": "MNT-GOOG-PROD",
            },
            {
                "contact": {
                    "address": "Google Inc. PO BOX 369 CA 94041 "
                    "Mountain View United States",
                    "kind": "group",
                    "name": "Abuse-C Role",
                },
                "name": "AR15518-RIPE",
            },
        ],
        "host": "2a00:1450:4006:80e::200e",
        "mask": "128",
        "network": {
            "cidr": "2a00:1450:4000::/37",
            "handle": "2a00:1450:4000::/37",
            "name": "IE-GOOGLE-2a00-1450-4000-1",
            "parent_handle": "2a00:1450::/29",
        },
        "version": 6,
    }


def testAgentWhoisIP_whenDnsRecordMsgRecieved_emitsWhoisRecords(
    scan_message_dns_resolver_record: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Test collecting whois of IP addresses in a dns resolver record message."""
    test_agent.process(scan_message_dns_resolver_record)

    assert len(agent_mock) == len(scan_message_dns_resolver_record.data["values"])
    assert agent_mock[0].selector == "v3.asset.ip.v4.whois"


def testAgentWhoisIP_whenDnsAAAAMsgRecieved_emitsWhoisRecords(
    scan_message_dns_aaaa_record: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Test collecting whois of IP addresses in a dns aaaa record message."""
    test_agent.process(scan_message_dns_aaaa_record)

    assert len(agent_mock) == len(scan_message_dns_aaaa_record.data["values"])
    assert agent_mock[0].selector == "v3.asset.ip.v6.whois"


def testAgentWhoisIP_whenIPv4WithMaskTarget_returnsWhoisRecord(
    scan_message_ipv4_mask: message.Message,
    scan_message_ipv4_mask_2: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Test collecting whois of an IPv4 address."""
    test_agent.process(scan_message_ipv4_mask)
    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.ip.v4.whois"
    assert agent_mock[0].data == {
        "asn_cidr": "8.8.8.0/24",
        "asn_country_code": "US",
        "asn_date": "2023-12-28",
        "asn_description": "GOOGLE, US",
        "asn_number": 15169,
        "asn_registry": "arin",
        "entities": [
            {
                "contact": {
                    "address": "1600 Amphitheatre Parkway\n"
                    "Mountain View\n"
                    "CA\n"
                    "94043\n"
                    "United States",
                    "kind": "org",
                    "name": "Google LLC",
                },
                "name": "GOGL",
            }
        ],
        "host": "8.8.8.1",
        "mask": "32",
        "network": {
            "cidr": "8.8.8.0/24",
            "handle": "NET-8-8-8-0-2",
            "name": "GOGL",
            "parent_handle": "NET-8-0-0-0-0",
        },
        "version": 4,
    }
    test_agent.process(scan_message_ipv4_mask_2)
    assert len(agent_mock) == 2


def testAgentWhoisIP_whenDomainScopeArgAndDnsRecordMsgInScope_emitsWhoisRecords(
    scan_message_dns_resolver_record: message.Message,
    whois_ip_agent_with_scope_arg: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mock_whois_lookup: None,
) -> None:
    """Ensure the domain scope argument is enforced, and dns records of domains in the scope should be processed."""
    del agent_persist_mock

    whois_ip_agent_with_scope_arg.process(scan_message_dns_resolver_record)

    assert len(agent_mock) == len(scan_message_dns_resolver_record.data["values"])
    assert agent_mock[0].selector == "v3.asset.ip.v4.whois"


def testAgentWhoisIP_whenDomainScopeArgAndDnsRecordMsgNotInScope_targetShouldNotBeProcessed(
    whois_ip_agent_with_scope_arg: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """Ensure the domain scope argument is enforced, and dns records of
    domains not in the scope should not be processed."""
    del agent_persist_mock
    selector = "v3.asset.domain_name.dns_record"
    msg_data = {
        "name": "google.co",
        "record": "resolver",
        "values": ["8.8.8.8", "8.8.8.9", "8.8.8.10"],
    }
    msg = message.Message.from_data(selector, data=msg_data)

    whois_ip_agent_with_scope_arg.process(msg)

    assert len(agent_mock) == 0


def testAgentWhoisIP_whenRDAPIsDown_shouldRetry(
    mocker: plugin.MockerFixture,
    scan_message_ipv4: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """Test collecting whois of an IPv4 address, when server is down should retry."""
    del agent_persist_mock
    mock_request = mocker.patch(
        "urllib.request.OpenerDirector.open", return_result=mocker.Mock(status=501)
    )

    test_agent.process(scan_message_ipv4)

    assert len(agent_mock) == 0
    assert mock_request.call_count == 2


def testWhoisIP_whenIPv4AssetReachCIDRLimit_raiseValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    scan_message_ipv4_with_mask8: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV4 and the Limit is reached."""
    with pytest.raises(ValueError, match="Subnet mask below 16 is not supported."):
        test_agent.process(scan_message_ipv4_with_mask8)


def testWhoisIP_whenIPv4AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    mocker: plugin.MockerFixture,
    scan_message_ipv4_with_mask16: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV4 and the Limit is not reached."""
    mocker.patch(
        "ostorlab.agent.mixins.agent_persist_mixin.AgentPersistMixin.add_ip_network",
        return_value=False,
    )

    test_agent.process(scan_message_ipv4_with_mask16)


def testWhoisIP_whenIPv6AssetReachCIDRLimit_raiseValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    scan_message_ipv6_with_mask64: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV6 and the Limit is reached."""
    with pytest.raises(ValueError, match="Subnet mask below 112 is not supported."):
        test_agent.process(scan_message_ipv6_with_mask64)


def testWhoisIP_whenIPv6AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    mocker: plugin.MockerFixture,
    scan_message_ipv6_with_mask112: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV6 and the Limit is not reached."""
    mocker.patch(
        "ostorlab.agent.mixins.agent_persist_mixin.AgentPersistMixin.add_ip_network",
        return_value=False,
    )

    test_agent.process(scan_message_ipv6_with_mask112)


def testWhoisIP_whenIPAssetHasIncorrectVersion_raiseValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    scan_message_ipv_with_incorrect_version: message.Message,
) -> None:
    """Test the CIDR Limit in case IP has incorrect version."""
    with pytest.raises(ValueError, match="Incorrect ip version 5."):
        test_agent.process(scan_message_ipv_with_incorrect_version)


def testWhoisIP_whenIPHasNoASN_doesNotCrash(
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
    scan_message_global_ipv4_with_mask32: message.Message,
) -> None:
    """Test the CIDR Limit in case IP has no ASN."""
    mocker.patch(
        "ostorlab.agent.mixins.agent_persist_mixin.AgentPersistMixin.add_ip_network",
        return_value=True,
    )
    mocker.patch(
        "agent.whois_ip_agent._get_whois_record",
        side_effect=ipwhois.exceptions.ASNRegistryError,
    )

    test_agent.process(scan_message_global_ipv4_with_mask32)

    assert len(agent_mock) == 0


def testWhoisIP_withIPv4AndMaskButNoVersion_shouldHandleVersionCorrectly(
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """Test that process() handles the case when the version is None."""
    message_data = {"host": "80.121.155.176", "mask": "29"}
    test_message = message.Message.from_data(
        selector="v3.asset.ip.v4",
        data=message_data,
    )

    with (
        mock.patch.object(test_agent, "_redis_client") as mock_redis_client,
        mock.patch.object(test_agent, "add_ip_network") as mock_add_ip_network,
        mock.patch.object(test_agent, "start", mock.MagicMock()),
        mock.patch.object(test_agent, "run", mock.MagicMock()),
        mock.patch("agent.whois_ip_agent.WhoisIPAgent.main", mock.MagicMock()),
    ):
        mock_redis_client.sismember.return_value = False

        mock_add_ip_network.return_value = None

        test_agent.process(test_message)

        mock_add_ip_network.assert_called_once()


def testWhoisIP_whenInvalidIPAddressIsProvided_raisesValueError(
    test_agent: whois_ip_agent.WhoisIPAgent,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that a ValueError is raised when an invalid IP address is provided."""
    input_selector = "v3.asset.ip.v4"
    input_data = {"host": "invalid_ip", "mask": "24"}
    ip_msg = message.Message.from_data(selector=input_selector, data=input_data)

    with pytest.raises(ValueError, match="Invalid IP address: invalid_ip"):
        test_agent.process(ip_msg)


def testWhoisIp_whenASNParseErrorOccure_logWithoutCrash(
    test_agent: whois_ip_agent.WhoisIPAgent,
    scan_message_ipv4: message.Message,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that ASNParseError is caught and logged."""
    mocker.patch(
        "ipwhois.IPWhois.lookup_rdap", side_effect=ipwhois.exceptions.ASNParseError
    )

    test_agent.process(scan_message_ipv4)

    assert len(agent_mock) == 0
    assert "ASN parse error for IP" in caplog.text


def testAgentWhoisIP_whenAsnTarget_emitsAsnWhoisRecord(
    scan_message_asn: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    arin_rdap_record: dict[str, Any],
) -> None:
    mocker.patch(
        "agent.asn_whois_data_handler.get_asn_record", return_value=arin_rdap_record
    )

    test_agent.process(scan_message_asn)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.asset.asn.whois"
    assert agent_mock[0].data == {
        "asn": "15169",
        "name": "GOOGLE",
        "org": "Google LLC",
        "registry": "arin",
        "allocated_date": "2000-03-30",
        "updated_date": "2012-02-24",
        "rdap_url": "https://rdap.arin.net/registry/autnum/15169",
    }


def testAgentWhoisIP_whenSameAsnTwice_emitsOnce(
    scan_message_asn: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    arin_rdap_record: dict[str, Any],
) -> None:
    lookup = mocker.patch(
        "agent.asn_whois_data_handler.get_asn_record", return_value=arin_rdap_record
    )

    test_agent.process(scan_message_asn)
    test_agent.process(scan_message_asn)

    assert len(agent_mock) == 1
    assert lookup.call_count == 1


def testAgentWhoisIP_whenAsnHasNoRdapRecord_emitsNothing(
    scan_message_asn: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.asn_whois_data_handler.get_asn_record", return_value=None)

    test_agent.process(scan_message_asn)

    assert len(agent_mock) == 0


def testAgentWhoisIP_whenRdapLookupFails_logsTheErrorWithoutEmitting(
    scan_message_asn: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    mocker.patch("requests.get", return_value=mock.Mock(status_code=503))
    mocker.patch.object(
        asn_whois_data_handler.get_asn_record.retry,  # type: ignore[attr-defined]
        "wait",
        tenacity.wait_none(),
    )

    test_agent.process(scan_message_asn)

    assert len(agent_mock) == 0
    assert "RDAP answered 503 for AS15169" in caplog.text


def testAgentWhoisIP_whenRdapLookupFailedBefore_looksUpTheAsnAgain(
    scan_message_asn: message.Message,
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    arin_rdap_record: dict[str, Any],
) -> None:
    mocker.patch(
        "agent.asn_whois_data_handler.get_asn_record",
        side_effect=[
            asn_whois_data_handler.RetryableRDAPError("RDAP answered 503"),
            arin_rdap_record,
        ],
    )

    test_agent.process(scan_message_asn)
    test_agent.process(scan_message_asn)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.asset.asn.whois"


def _dns_record_message(*values: str) -> message.Message:
    return message.Message.from_data(
        "v3.asset.domain_name.dns_record",
        data={"name": "ostorlab.co", "record": "resolver", "values": list(values)},
    )


def testAgentWhoisIP_whenReuseOnAndSecondIPInSameNetwork_reusesRdapRecord(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """The second IP of a /24 with the same routed prefix gets the stored network and entities."""
    whois_ip_agent_with_rdap_reuse.process(
        _dns_record_message("172.64.148.10", "172.64.148.20")
    )

    assert asn_lookup_mock.call_count == 2
    assert rdap_lookup_mock.call_count == 1
    assert len(agent_mock) == 2
    assert agent_mock[1].data == {
        "host": "172.64.148.20",
        "mask": "32",
        "version": 4,
        "asn_cidr": "172.64.144.0/20",
        "asn_country_code": "US",
        "asn_date": "2010-07-14",
        "asn_description": "CLOUDFLARENET, US",
        "asn_number": 13335,
        "asn_registry": "arin",
        "network": {
            "cidr": "172.64.0.0/13",
            "handle": "NET-172.64.0.0/13",
            "name": "CLOUDFLARENET",
            "parent_handle": "NET-172-0-0-0-0",
        },
        "entities": [
            {
                "name": "CLOUD14",
                "contact": {
                    "name": "Cloudflare, Inc.",
                    "kind": "org",
                    "address": "101 Townsend Street\nSan Francisco\nCA\n94107\nUnited States",
                },
            }
        ],
    }
    assert agent_mock[0].data["network"] == agent_mock[1].data["network"]
    assert agent_mock[0].data["entities"] == agent_mock[1].data["entities"]
    assert agent_mock[0].data["host"] == "172.64.148.10"


def testAgentWhoisIP_whenReuseOnAndSameNetworkButOtherRoutedPrefix_queriesRdap(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    redis_set_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
    mocker: plugin.MockerFixture,
) -> None:
    """An IP of the same /24 routed in another prefix makes its own RDAP query."""
    asn_cidrs = {
        "172.64.148.10": "172.64.144.0/20",
        "172.64.148.20": "172.64.148.16/29",
    }
    mocker.patch(
        "agent.whois_ip_agent._get_asn_record",
        side_effect=lambda host: {"asn": "13335", "asn_cidr": asn_cidrs[host]},
    )

    whois_ip_agent_with_rdap_reuse.process(
        _dns_record_message("172.64.148.10", "172.64.148.20")
    )

    assert rdap_lookup_mock.call_count == 2
    assert len(agent_mock) == 2
    assert agent_mock[1].data["asn_cidr"] == "172.64.148.16/29"


def testAgentWhoisIP_whenEntityHasNoContact_storesEmptyContact() -> None:
    """An entity without contact is stored with an empty contact."""
    stored_record = whois_ip_agent._prepare_stored_rdap_record(
        {
            "network": {"cidr": "172.64.0.0/13"},
            "objects": {"NOC": {"handle": "NOC", "contact": None}},
        },
        "172.64.144.0/20",
    )

    assert stored_record["objects"] == {"NOC": {"handle": "NOC", "contact": {}}}


def testAgentWhoisIP_whenReuseOnAndStoredEntityContactIsNone_reusesRecordWithoutCrash(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """Stored entities with a None or empty contact are reused without crashing."""
    agent_persist_mock["agent_whois_ip_rdap:172.64.148.0/24"] = json.dumps(
        {
            "asn_cidr": "172.64.144.0/20",
            "network": {"cidr": "172.64.0.0/13"},
            "objects": {
                "NOC": {"handle": "NOC", "contact": None},
                "ABUSE": {"handle": "ABUSE", "contact": {}},
            },
        }
    ).encode()

    whois_ip_agent_with_rdap_reuse.process(_dns_record_message("172.64.148.10"))

    assert rdap_lookup_mock.call_count == 0
    assert len(agent_mock) == 1
    assert [entity["name"] for entity in agent_mock[0].data["entities"]] == [
        "NOC",
        "ABUSE",
    ]


def testAgentWhoisIP_whenReuseOnAndStoredRecordHasNoRoutedPrefix_queriesRdap(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """A stored record without asn_cidr is not reused and is replaced by a fresh query."""
    agent_persist_mock["agent_whois_ip_rdap:172.64.148.0/24"] = json.dumps(
        {"network": {"cidr": "172.64.0.0/13"}, "objects": {}}
    ).encode()

    whois_ip_agent_with_rdap_reuse.process(_dns_record_message("172.64.148.10"))

    assert rdap_lookup_mock.call_count == 1
    assert redis_set_mock.call_count == 1
    stored_record = json.loads(
        agent_persist_mock["agent_whois_ip_rdap:172.64.148.0/24"]
    )
    assert stored_record["asn_cidr"] == "172.64.144.0/20"
    assert len(agent_mock) == 1


def testAgentWhoisIP_whenReuseOnAndIPInAnotherNetwork_queriesRdap(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """An IP of another /24 makes its own RDAP query."""
    whois_ip_agent_with_rdap_reuse.process(
        _dns_record_message("172.64.148.10", "172.64.149.10")
    )

    assert rdap_lookup_mock.call_count == 2
    assert len(agent_mock) == 2


def testAgentWhoisIP_whenReuseOnAndRegistryNetworkSmallerThan24_doesNotStoreRecord(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock_sub_block: mock.MagicMock,
) -> None:
    """A registry network smaller than the /24 is never reused for the neighbours."""
    whois_ip_agent_with_rdap_reuse.process(
        _dns_record_message("203.0.113.9", "203.0.113.200")
    )

    assert rdap_lookup_mock_sub_block.call_count == 2
    assert redis_set_mock.call_count == 0
    assert "agent_whois_ip_rdap:203.0.113.0/24" not in agent_persist_mock
    assert len(agent_mock) == 2


def testAgentWhoisIP_whenReuseOnAndIPv6_reusesRdapRecordWithin48(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock_ipv6: mock.MagicMock,
) -> None:
    """IPv6 addresses reuse the RDAP record within their /48."""
    whois_ip_agent_with_rdap_reuse.process(
        _dns_record_message("2606:4700:10::1", "2606:4700:10:1::1", "2606:4700:11::1")
    )

    assert rdap_lookup_mock_ipv6.call_count == 2
    assert "agent_whois_ip_rdap:2606:4700:10::/48" in agent_persist_mock
    assert "agent_whois_ip_rdap:2606:4700:11::/48" in agent_persist_mock
    assert len(agent_mock) == 3
    assert agent_mock[1].selector == "v3.asset.ip.v6.whois"
    assert agent_mock[1].data["network"]["cidr"] == "2606:4700::/32"


def testAgentWhoisIP_whenReuseOnAndRecordStored_setsSevenDaysExpiry(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """The stored record expires after 7 days."""
    whois_ip_agent_with_rdap_reuse.process(_dns_record_message("172.64.148.10"))

    redis_set_mock.assert_called_once_with(
        "agent_whois_ip_rdap:172.64.148.0/24", mock.ANY, ex=7 * 24 * 60 * 60
    )


def testAgentWhoisIP_whenReuseOff_queriesRdapForEveryIP(
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """Without the argument, every IP gets a full RDAP lookup and nothing is stored."""
    whois_lookup_mock = mocker.patch(
        "agent.whois_ip_agent._get_whois_record",
        return_value={"network": {"cidr": "172.64.0.0/13"}, "objects": {}},
    )
    redis_set_mock = mocker.patch.object(test_agent._redis_client, "set")

    test_agent.process(_dns_record_message("172.64.148.10", "172.64.148.20"))

    assert whois_lookup_mock.call_count == 2
    assert rdap_lookup_mock.call_count == 0
    assert redis_set_mock.call_count == 0
    assert len(agent_mock) == 2


def testAgentWhoisIP_whenFirstIPOfDnsRecordProcessedBefore_looksUpTheNextIP(
    test_agent: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """An IP processed before is skipped and the record's next IP is still looked up."""
    whois_lookup_mock = mocker.patch(
        "agent.whois_ip_agent._get_whois_record",
        return_value={"network": {"cidr": "172.64.0.0/13"}, "objects": {}},
    )
    test_agent.set_add("agent_whois_ip_asset", "172.64.148.10")

    test_agent.process(_dns_record_message("172.64.148.10", "172.64.148.20"))

    assert whois_lookup_mock.call_count == 1
    assert whois_lookup_mock.call_args.args[0] == "172.64.148.20"
    assert len(agent_mock) == 1
    assert agent_mock[0].data["host"] == "172.64.148.20"


def testAgentWhoisIP_whenReuseOnAndStoredRecordIsCorrupt_queriesRdap(
    whois_ip_agent_with_rdap_reuse: whois_ip_agent.WhoisIPAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    redis_set_mock: mock.MagicMock,
    asn_lookup_mock: mock.MagicMock,
    rdap_lookup_mock: mock.MagicMock,
) -> None:
    """A stored record that cannot be decoded is ignored and replaced by a fresh query."""
    agent_persist_mock["agent_whois_ip_rdap:172.64.148.0/24"] = b"{not json"

    whois_ip_agent_with_rdap_reuse.process(_dns_record_message("172.64.148.10"))

    assert rdap_lookup_mock.call_count == 1
    assert redis_set_mock.call_count == 1
    assert len(agent_mock) == 1
    assert agent_mock[0].data["network"]["cidr"] == "172.64.0.0/13"
