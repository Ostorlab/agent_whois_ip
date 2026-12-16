"""Unit tests for the whois IP message data handler."""

import ipaddress

from agent import ipwhois_data_handler


def testPrepareWhoisMessageData_whenEntityHasNoContact_emitsEntityWithEmptyContactFields() -> (
    None
):
    """Entities without a vCard come back from ipwhois with a None contact."""
    ip = ipaddress.ip_address("8.8.8.8")
    record = {"objects": {"X": {"handle": "X", "contact": None}}}

    message = ipwhois_data_handler.prepare_whois_message_data(ip, record)

    assert message["entities"][0]["name"] == "X"
    assert message["entities"][0]["contact"]["name"] is None
    assert message["entities"][0]["contact"]["kind"] is None
