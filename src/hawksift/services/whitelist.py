"""Whitelist of IPs and CIDR ranges protected from blocking."""

import ipaddress
import logging
from collections.abc import Iterable
from pathlib import Path

LOGGER = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_MAX_SHOWN = 10
_COMPATIBLE = ipaddress.IPv6Network("::/96")

DEFAULT_ENTRIES: tuple[str, ...] = ("127.0.0.0/8", "::1")


def normalize_ip(value: object) -> IPAddress | None:
    """Returns the canonical IP (IPv4 for ``::ffff:a.b.c.d``) or ``None`` if invalid."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class WhitelistError(ValueError):
    """The file is not what the person thinks it is, so it cannot be trusted."""


class Whitelist:
    """Set of exempt networks; accepts single IPs and CIDR ranges."""

    def __init__(self, entries: Iterable[str] = (), *, include_defaults: bool = True) -> None:
        self._networks: list[IPNetwork] = []
        if include_defaults:
            for entry in DEFAULT_ENTRIES:
                self.add(entry)
        for entry in entries:
            if not self.add(entry):
                LOGGER.warning("Invalid whitelist entry ignored: %r", entry, extra={"entry": entry})

    def add(self, entry: str) -> bool:
        """Adds an IP or network; returns ``False`` if the entry is invalid."""
        try:
            written = ipaddress.ip_interface(entry.strip())
        except ValueError:
            return False
        network: IPNetwork = written.network
        if isinstance(network, ipaddress.IPv6Network):
            if network.subnet_of(_MAPPED):
                # ``normalize_ip`` turns these addresses into IPv4, so their network goes too.
                first = int(network.network_address) - int(_MAPPED.network_address)
                network = ipaddress.IPv4Network((first, network.prefixlen - _MAPPED.prefixlen))
            elif written.ip in _MAPPED or ("." in entry and written.ip in _COMPATIBLE):
                return False  # an IPv4 prefix (/24) or an old notation: no IPv4 would match
        self._networks.append(network)
        return True

    def __contains__(self, value: object) -> bool:
        address = normalize_ip(value)
        if address is None:
            return False
        return any(
            address.version == network.version and address in network for network in self._networks
        )

    @classmethod
    def from_file(
        cls, path: str | Path, *, required: bool = False, strict: bool = False
    ) -> "Whitelist":
        """Loads one entry per line; ignores empty lines and ``#`` comments.

        A file that exists but cannot be read always raises ``WhitelistError``. So does a
        missing one with ``required`` and an invalid line with ``strict``.
        """
        whitelist = cls()
        text = _read(Path(path), required=required)
        if text is None:
            return whitelist
        lines = [line.split("#", 1)[0].strip() for line in text.splitlines()]
        entries = [(number, entry) for number, entry in enumerate(lines, 1) if entry]
        invalid = [(number, entry) for number, entry in entries if not whitelist.add(entry)]
        if invalid and strict:
            # Not their contents: it could be the wrong file, with something private in it.
            found = ", ".join(f"line {number}" for number, _ in invalid[:_MAX_SHOWN])
            more = f" and {len(invalid) - _MAX_SHOWN} more" if len(invalid) > _MAX_SHOWN else ""
            raise WhitelistError(
                f"the whitelist {path} has entries that are not a valid IP or CIDR range "
                f"({found}{more})"
            )
        for _, entry in invalid:
            LOGGER.warning("Invalid whitelist entry ignored: %r", entry, extra={"entry": entry})
        for network in whitelist._networks:
            if network.prefixlen == 0:
                LOGGER.warning("The whitelist protects every IPv%d address", network.version)
        if strict and not entries:
            LOGGER.warning("The whitelist is empty: it protects no address of yours")
        return whitelist


def _read(path: Path, *, required: bool) -> str | None:
    """The text of the file, or ``None`` if it is missing and it was not required."""
    try:
        text = path.read_text(encoding="utf-8-sig")  # Notepad may write a BOM
    except FileNotFoundError:
        if not required:
            return None
        raise WhitelistError(f"the whitelist {path} does not exist") from None
    except UnicodeDecodeError:
        text = "\0"
    except OSError as error:
        raise WhitelistError(f"the whitelist {path} cannot be read: {error}") from error
    if "\0" in text:  # UTF-16 without a BOM is valid UTF-8 full of null characters
        raise WhitelistError(f"the whitelist {path} is not in UTF-8: save it in that encoding")
    return text
