import csv
import ipaddress
from pathlib import Path
from typing import Iterable

TARGET_KEY = tuple[str, str]
TLS_RESULT_COLUMNS = (
    "TLS1.0 Result",
    "TLS1.1 Result",
    "TLS1.2 Result",
    "TLS1.3 Result",
)


def read_results(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        required = {"IPv4", "Domain", "CH Count", *TLS_RESULT_COLUMNS}
        missing = required.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing required columns: {', '.join(sorted(missing))}")

        rows = []
        seen: set[TARGET_KEY] = set()
        for line_number, row in enumerate(reader, start=2):
            key = ((row["IPv4"] or "").strip(), (row["Domain"] or "").strip())
            if not all(key):
                raise ValueError(f"{path}: missing IP or domain on row {line_number}")
            if key in seen:
                raise ValueError(f"{path}: duplicate target {key!r} on row {line_number}")
            seen.add(key)

            try:
                ch_count = int(row["CH Count"])
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"{path}: invalid ClientHello count on row {line_number}"
                ) from error
            if ch_count < 0:
                raise ValueError(
                    f"{path}: negative ClientHello count on row {line_number}"
                )
            row["CH Count"] = str(ch_count)
            rows.append(row)
    return rows


def read_targets(path: Path) -> set[TARGET_KEY]:
    targets: set[TARGET_KEY] = set()
    with path.open(newline="", encoding="utf-8-sig") as file:
        for line_number, row in enumerate(csv.reader(file), start=1):
            if not row or all(not value.strip() for value in row):
                continue
            if len(row) < 2:
                raise ValueError(f"{path}: expected IP,domain on row {line_number}")
            ip, domain = row[0].strip(), row[1].strip()
            if line_number == 1 and ip.lower() in {"ip", "ipv4"}:
                continue
            if not ip or not domain:
                raise ValueError(f"{path}: missing IP or domain on row {line_number}")
            key = (ip, domain)
            if key in targets:
                raise ValueError(f"{path}: duplicate target {key!r} on row {line_number}")
            targets.add(key)
    return targets


def read_blocklist(path: Path) -> list[ipaddress.IPv4Network]:
    networks = []
    with path.open(encoding="utf-8-sig") as file:
        for line_number, raw_line in enumerate(file, start=1):
            value = raw_line.strip()
            if not value or value.startswith("#"):
                continue
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as error:
                raise ValueError(
                    f"{path}: invalid IP address or prefix on line {line_number}: {value!r}"
                ) from error
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(
                    f"{path}: expected IPv4 address or prefix on line {line_number}"
                )
            networks.append(network)
    return networks


def is_blocklisted(ip: str, networks: Iterable[ipaddress.IPv4Network]) -> bool:
    address = ipaddress.ip_address(ip)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"expected IPv4 target address, got {ip!r}")
    return any(address in network for network in networks)


def write_metrics(path: Path, metrics: list[tuple[str, str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(("metric", "value", "definition"))
        writer.writerows(metrics)
