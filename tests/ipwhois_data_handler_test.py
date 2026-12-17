"""Unit tests for the whois IP message data handler."""

import ipaddress

from agent import ipwhois_data_handler


def testPrepareWhoisMessageData_whenEntityContactIsNone_emitsEntityWithNoneContactFields() -> (
    None
):
    """Entities without a vCard come back from ipwhois with a None contact."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {"objects": {"X": {"handle": "X", "contact": None}}}

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["name"] == "X"
    assert message["entities"][0]["contact"]["name"] is None
    assert message["entities"][0]["contact"]["kind"] is None
    assert message["entities"][0]["contact"]["address"] is None


def testPrepareWhoisMessageData_whenEntityHasNoContactKey_emitsEntityWithNoneContactFields() -> (
    None
):
    """Entities lacking the contact key produce None contact fields."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {"objects": {"X": {"handle": "X"}}}

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["contact"]["name"] is None
    assert message["entities"][0]["contact"]["kind"] is None
    assert message["entities"][0]["contact"]["address"] is None


def testPrepareWhoisMessageData_whenEntityHasContact_emitsContactFields() -> None:
    """A populated contact keeps its name, kind and joined address."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {
        "objects": {
            "X": {
                "handle": "X",
                "contact": {
                    "name": "Google LLC",
                    "kind": "org",
                    "address": [{"value": "1600 Amphitheatre"}, {"value": "CA"}],
                },
            }
        }
    }

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["contact"] == {
        "name": "Google LLC",
        "kind": "org",
        "address": "1600 Amphitheatre CA",
    }


def testPrepareWhoisMessageData_whenAddressHasEntryWithoutValue_skipsThatEntry() -> (
    None
):
    """Address entries lacking a value are left out of the joined address."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {
        "objects": {
            "X": {
                "handle": "X",
                "contact": {
                    "address": [{"value": "CA"}, {"value": None}, {"type": "work"}],
                },
            }
        }
    }

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["contact"]["address"] == "CA"


def testPrepareWhoisMessageData_whenAddressListIsEmpty_emitsNoneAddress() -> None:
    """An empty address list is treated like a missing address."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {"objects": {"X": {"handle": "X", "contact": {"address": []}}}}

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["contact"]["address"] is None
