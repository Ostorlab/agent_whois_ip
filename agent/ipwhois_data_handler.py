"""Helper module for preparing the whois IP messages."""

import ipaddress
import logging
from typing import Any

from ostorlab.agent.message import message as m

logger = logging.getLogger(__name__)


def prepare_whois_message_data(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, record: dict[str, Any]
) -> dict[str, Any]:
    """Prepares data of the whois IP message.

    Args:
        ip: IP address target of the whois data.
        record: Whois data records.

    Returns:
        Dict whois message.
    """

    whois_message: dict[str, Any] = {
        "host": str(ip),
        "mask": str(ip.max_prefixlen),
        "version": ip.version,
        "network": {
            "cidr": record.get("network", {}).get("cidr"),
            "name": record.get("network", {}).get("name"),
            "handle": record.get("network", {}).get("handle"),
            "parent_handle": record.get("network", {}).get("parent_handle"),
        },
        "entities": [
            {
                "name": e.get("handle"),
                "contact": {
                    "name": (e.get("contact") or {}).get("name"),
                    "kind": (e.get("contact") or {}).get("kind"),
                    "address": _get_entity_address(e),
                },
            }
            for e in record.get("objects", {}).values()
        ],
    }

    if record.get("asn_registry") is not None:
        whois_message["asn_registry"] = record.get("asn_registry")
    if record.get("asn") is not None and record.get("asn", "").isnumeric() is True:
        asn: str = record.get("asn", "")
        whois_message["asn_number"] = int(asn)
    if record.get("asn_country_code") is not None:
        whois_message["asn_country_code"] = record.get("asn_country_code")
    if record.get("asn_date") is not None:
        whois_message["asn_date"] = record.get("asn_date")
    if record.get("asn_description") is not None:
        whois_message["asn_description"] = record.get("asn_description")
    if record.get("asn_cidr") is not None:
        whois_message["asn_cidr"] = record.get("asn_cidr")
    return whois_message


def _get_entity_address(e: dict[str, Any]) -> str | None:
    """Joins the address values of an RDAP entity contact.

    Args:
        e: RDAP entity record.

    Returns:
        The joined address, or None when the contact, its address list or every address value is missing.
    """
    addresses = (e.get("contact") or {}).get("address")
    if addresses is None or len(addresses) == 0:
        return None
    values = [v for a in addresses if (v := a.get("value")) is not None]
    if len(values) == 0:
        return None
    return " ".join(values)


def get_ips_from_dns_record_message(
    message: m.Message,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Extract IP address from DNS record messages.

    Args:
        message: DNS Record Message.

    Returns:
        List of IP addresses.
    """
    ip_addresses = []
    if message.data["record"] in ("resolver", "a", "aaaa"):
        try:
            values = [
                ipaddress.ip_address(value) for value in message.data.get("values", [])
            ]
            ip_addresses.extend(values)
        except ipaddress.AddressValueError as e:
            logger.error("%s", e)
    return ip_addresses
