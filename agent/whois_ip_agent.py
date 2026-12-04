"""WhoisIP agent implementation that processes both DNS records and IP assets."""

import ipaddress
import json
import logging
import re
from typing import Any
from typing import cast

import ipwhois
import requests
import tenacity
from ipwhois import asn as ipwhois_asn
from ipwhois import exceptions
from ipwhois import net as ipwhois_net
from ipwhois import rdap as ipwhois_rdap
from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin as persist_mixin
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import asn_whois_data_handler
from agent import ipwhois_data_handler

ASN_STORAGE_NAME = "agent_whois_ip_asn"
RDAP_RECORD_STORAGE_NAME = "agent_whois_ip_rdap"
RDAP_RECORD_TTL_SECONDS = 7 * 24 * 60 * 60
IPV4_RDAP_REUSE_PREFIX = 24
IPV6_RDAP_REUSE_PREFIX = 48
# Network and entity fields read by `ipwhois_data_handler.prepare_whois_message_data`.
STORED_NETWORK_FIELDS = ("cidr", "name", "handle", "parent_handle")
STORED_CONTACT_FIELDS = ("name", "kind", "address")

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    level="INFO",
    force=True,
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
)
logger = logging.getLogger(__name__)

MAX_RETRY_ATTEMPTS = 2
WAIT_BETWEEN_RETRY = 3
IPV4_CIDR_LIMIT = 16
IPV6_CIDR_LIMIT = 112


@tenacity.retry(
    stop=tenacity.stop_after_attempt(MAX_RETRY_ATTEMPTS),
    wait=tenacity.wait_fixed(WAIT_BETWEEN_RETRY),
    retry=tenacity.retry_if_exception_type(ipwhois.exceptions.HTTPLookupError),
    reraise=True,
)
def _get_whois_record(host: str) -> dict[str, Any]:
    lookup_rdap = ipwhois.IPWhois(host).lookup_rdap()
    return cast(dict[str, Any], lookup_rdap)


@tenacity.retry(
    stop=tenacity.stop_after_attempt(MAX_RETRY_ATTEMPTS),
    wait=tenacity.wait_fixed(WAIT_BETWEEN_RETRY),
    retry=tenacity.retry_if_exception_type(ipwhois.exceptions.HTTPLookupError),
    reraise=True,
)
def _get_asn_record(host: str) -> dict[str, Any]:
    """ASN fields of the IP, the first step of `IPWhois.lookup_rdap`."""
    asn_record = ipwhois_asn.IPASN(ipwhois_net.Net(host)).lookup()
    return cast(dict[str, Any], asn_record)


@tenacity.retry(
    stop=tenacity.stop_after_attempt(MAX_RETRY_ATTEMPTS),
    wait=tenacity.wait_fixed(WAIT_BETWEEN_RETRY),
    retry=tenacity.retry_if_exception_type(ipwhois.exceptions.HTTPLookupError),
    reraise=True,
)
def _get_rdap_record(host: str, asn_record: dict[str, Any]) -> dict[str, Any]:
    """Registry network and entities of the IP, the second step of `IPWhois.lookup_rdap` without its NIR lookup."""
    rdap_record = ipwhois_rdap.RDAP(ipwhois_net.Net(host)).lookup(asn_data=asn_record)
    return cast(dict[str, Any], rdap_record)


def _get_reuse_network(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """The /24 (IPv4) or /48 (IPv6) of the IP."""
    if ip.version == 4:
        prefix = IPV4_RDAP_REUSE_PREFIX
    else:
        prefix = IPV6_RDAP_REUSE_PREFIX
    return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)


def _covers_network(
    rdap_network: dict[str, Any] | None,
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    """True when the registry network spans the whole network."""
    if rdap_network is None:
        return False
    start_address = rdap_network.get("start_address")
    end_address = rdap_network.get("end_address")
    if start_address is None or end_address is None:
        return False
    try:
        start = ipaddress.ip_address(start_address)
        end = ipaddress.ip_address(end_address)
    except ValueError:
        return False
    if start.version != network.version or end.version != network.version:
        return False
    return int(start) <= int(network.network_address) and int(end) >= int(
        network.broadcast_address
    )


def _prepare_stored_rdap_record(
    rdap_record: dict[str, Any], asn_cidr: str
) -> dict[str, Any]:
    """The routed prefix of the IP plus the RDAP network and entity fields the whois message uses."""
    network = rdap_record.get("network", {})
    objects = {}
    for handle, entity in rdap_record.get("objects", {}).items():
        contact = entity.get("contact")
        if contact is None:
            stored_contact = {}
        else:
            stored_contact = {
                field: contact.get(field) for field in STORED_CONTACT_FIELDS
            }
        objects[handle] = {"handle": entity.get("handle"), "contact": stored_contact}
    return {
        "asn_cidr": asn_cidr,
        "network": {field: network.get(field) for field in STORED_NETWORK_FIELDS},
        "objects": objects,
    }


class WhoisIPAgent(agent.Agent, persist_mixin.AgentPersistMixin):
    """WhoisIP agent that collect IP registry and AS information using the RDAP protocol."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        agent.Agent.__init__(self, agent_definition, agent_settings)
        persist_mixin.AgentPersistMixin.__init__(self, agent_settings)
        self._scope_domain_regex: str | None = self.args.get("scope_domain_regex")
        self._reuse_rdap_record_within_network: bool = (
            self.args.get("reuse_rdap_record_within_network") is True
        )

    def process(self, message: m.Message) -> None:
        """Process DNS records, IP and ASN assets to emit whois record.

        Args:
            message: DNS record, IP or ASN asset message.

        Returns:
            None
        """
        logger.debug("processing message of selector %s", message.selector)
        if message.selector.startswith("v3.asset.domain_name.dns_record"):
            return self._process_dns_record(message)
        if message.selector.startswith("v3.asset.asn"):
            return self._process_asn(message)
        host = message.data.get("host")
        if host is not None:
            return self._process_ip(message, host)

    def _is_domain_in_scope(self, domain: str) -> bool:
        """Check if a domain is in the scan scope with a regular expression."""
        if self._scope_domain_regex is None:
            return True
        domain_in_scope = re.match(self._scope_domain_regex, domain)
        if domain_in_scope is None:
            logger.warning(
                "Domain %s is not in scanning scope %s",
                domain,
                self._scope_domain_regex,
            )
            return False
        else:
            return True

    def _process_dns_record(self, message: m.Message) -> None:
        domain = message.data["name"]
        is_domain_in_scope = self._is_domain_in_scope(domain)
        if is_domain_in_scope is False:
            return

        ip_addresses = ipwhois_data_handler.get_ips_from_dns_record_message(message)
        for ip in ip_addresses:
            host = str(ip)
            if self.set_add("agent_whois_ip_asset", host):
                logger.info("processing ip %s", host)
                try:
                    record = self._lookup_whois_record(ip)
                    whois_message = ipwhois_data_handler.prepare_whois_message_data(
                        ip, record
                    )
                    self._emit_whois_message(whois_message)
                except (
                    ipwhois.exceptions.IPDefinedError,
                    ipwhois.exceptions.HTTPLookupError,
                    ipwhois.exceptions.ASNRegistryError,
                ):
                    # Case where of the loopback address.
                    logger.warning(
                        "some data not found when agent_whois_ip_asset try to process IP "
                    )
            else:
                logger.info("target %s was processed before, skipping", host)
                continue

    def _process_ip(self, message: m.Message, host: str) -> None:
        mask = message.data.get("mask")
        if mask is None:
            network = ipaddress.ip_network(host)
        else:
            version = message.data.get("version")
            if version is None:
                try:
                    ip = ipaddress.ip_address(host)
                    version = ip.version
                except ValueError:
                    raise ValueError(f"Invalid IP address: {host}")
            if version not in (4, 6):
                raise ValueError(f"Incorrect ip version {version}.")
            elif version == 4 and int(mask) < IPV4_CIDR_LIMIT:
                raise ValueError(
                    f"Subnet mask below {IPV4_CIDR_LIMIT} is not supported."
                )
            elif version == 6 and int(mask) < IPV6_CIDR_LIMIT:
                raise ValueError(
                    f"Subnet mask below {IPV6_CIDR_LIMIT} is not supported."
                )
            network = ipaddress.ip_network(f"{host}/{mask}", strict=False)

        if self.add_ip_network("agent_whois_ip_asset", network):
            for address in network.hosts():
                try:
                    logger.info("processing IP %s", address)
                    record = self._lookup_whois_record(address)
                    whois_message = ipwhois_data_handler.prepare_whois_message_data(
                        address, record
                    )
                    self._emit_whois_message(whois_message)
                except (
                    ipwhois.exceptions.IPDefinedError,
                    ipwhois.exceptions.ASNRegistryError,
                    ipwhois.exceptions.HTTPLookupError,
                ):
                    # Case where of the loopback address.
                    logger.warning(
                        "Some data not found when agent_whois_ip_asset try to process IP %s",
                        address,
                    )
                except ipwhois.exceptions.ASNParseError:
                    logger.error("ASN parse error for IP %s", address)
                except exceptions.HTTPRateLimitError:
                    logger.warning("Rate limit error for IP %s", address)
        else:
            logger.info("target %s was processed before, exiting", network)
            return

    def _process_asn(self, message: m.Message) -> None:
        asn = message.data.get("asn")
        if asn is None:
            logger.warning("ASN message has no asn, skipping")
            return
        # The ASN is marked as processed once its lookup succeeded, so an ASN whose lookup failed is tried again.
        if self.set_is_member(ASN_STORAGE_NAME, asn) is True:
            logger.info("asn %s was processed before, exiting", asn)
            return
        logger.info("processing ASN %s", asn)
        try:
            record = asn_whois_data_handler.get_asn_record(asn)
        except (
            requests.RequestException,
            asn_whois_data_handler.RetryableRDAPError,
        ) as exc:
            logger.warning("RDAP lookup failed for AS%s: %s", asn, exc)
            return
        self.set_add(ASN_STORAGE_NAME, asn)
        if record is None:
            logger.warning("no RDAP record for AS%s", asn)
            return
        self.emit(
            "v3.asset.asn.whois",
            asn_whois_data_handler.prepare_asn_whois_message_data(asn, record),
        )

    def _lookup_whois_record(
        self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> dict[str, Any]:
        """Whois record of the IP, with the RDAP part reused from its /24 (/48) when the argument is on."""
        host = str(ip)
        if self._reuse_rdap_record_within_network is False:
            return _get_whois_record(host)

        asn_record = _get_asn_record(host)
        asn_cidr = asn_record.get("asn_cidr")
        network = _get_reuse_network(ip)
        key = f"{RDAP_RECORD_STORAGE_NAME}:{network}"
        stored_rdap_record = self._get_stored_rdap_record(key)
        # A different routed prefix may belong to another holder inside the same /24 (/48).
        if (
            stored_rdap_record is not None
            and asn_cidr is not None
            and stored_rdap_record.get("asn_cidr") == asn_cidr
        ):
            logger.info("reusing the RDAP record of %s for %s", network, host)
            return {
                **asn_record,
                "network": stored_rdap_record["network"],
                "objects": stored_rdap_record["objects"],
            }

        rdap_record = _get_rdap_record(host, asn_record)
        # A smaller registry network is a sub-block (e.g. reassigned to a customer) that its neighbours do not share.
        if (
            asn_cidr is not None
            and _covers_network(rdap_record.get("network"), network) is True
        ):
            self._redis_client.set(
                key,
                json.dumps(_prepare_stored_rdap_record(rdap_record, asn_cidr)),
                ex=RDAP_RECORD_TTL_SECONDS,
            )
        return {**asn_record, **rdap_record}

    def _get_stored_rdap_record(self, key: str) -> dict[str, Any] | None:
        """The stored RDAP network and entities, None when missing or not decodable."""
        value = self.get(key)
        if value is None:
            return None
        try:
            rdap_record = json.loads(value)
        except (
            json.JSONDecodeError,
            UnicodeDecodeError,
        ):
            logger.warning("stored RDAP record %s is not valid JSON", key)
            return None
        if (
            isinstance(rdap_record, dict) is False
            or isinstance(rdap_record.get("network"), dict) is False
            or isinstance(rdap_record.get("objects"), dict) is False
        ):
            logger.warning("stored RDAP record %s has an unexpected format", key)
            return None
        for entity in rdap_record["objects"].values():
            if isinstance(entity, dict) is False:
                logger.warning("stored RDAP record %s has an unexpected format", key)
                return None
            # The whois message reads the contact fields from a dict.
            if entity.get("contact") is None:
                entity["contact"] = {}
        return cast(dict[str, Any], rdap_record)

    def _emit_whois_message(self, whois_message: dict[str, Any]) -> None:
        """Emit the whois message depending on the type of host address"""
        if (version := whois_message.get("version")) is not None:
            if version == 4:
                self.emit("v3.asset.ip.v4.whois", whois_message)
            elif version == 6:
                self.emit("v3.asset.ip.v6.whois", whois_message)


if __name__ == "__main__":
    logger.info("starting agent ...")
    WhoisIPAgent.main()
