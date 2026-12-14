#!/usr/bin/env python3

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

CSV_URL = "https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv"
GROUPS_CSV_URL = "https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv"
SIGNATURE_SCHEMES_CSV_URL = (
    "https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv"
)
REPO_ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = REPO_ROOT / "tls-parameters-4.csv"
GROUPS_CSV_PATH = REPO_ROOT / "tls-parameters-8.csv"
SIGNATURE_SCHEMES_CSV_PATH = REPO_ROOT / "tls-signaturescheme.csv"
OUTPUT_PATH = REPO_ROOT / "model" / "iana.go"
VALUE_PATTERN = re.compile(r"0x([0-9A-Fa-f]{2}),0x([0-9A-Fa-f]{2})\Z")
GROUP_VALUE_PATTERN = re.compile(r"[0-9]+\Z")
GROUP_RANGE_PATTERN = re.compile(r"[0-9]+-[0-9]+\Z")
SIGNATURE_SCHEME_VALUE_PATTERN = re.compile(r"0x([0-9A-Fa-f]{4})\Z")
SIGNATURE_SCHEME_RANGE_PATTERN = re.compile(r"0x([0-9A-Fa-f]{4})-0x([0-9A-Fa-f]{4})\Z")
OBSOLETE_SUFFIX = " (OBSOLETE)"
BACKWARD_COMPATIBILITY = "Reserved for backward compatibility"

# TLS 1.2 (RFC 5246) hash/signature pairs that the registry only lists as
# "Reserved for backward compatibility". They are offered although RFC 8446,
# 4.2.3 forbids it, so that the list never keeps a TLS 1.2 server from
# selecting a cipher suite:
#   - DSA pairs: no named value covers DSA keys, so DHE_DSS suites of a server
#     with a DSA certificate would be missed without them.
#   - RSA and ECDSA with SHA-224: complete the SHA-1/SHA-2 pairs.
# The MD5 pairs (0x0101-0x0103) are left out: MD5 is broken, and an RSA key
# works with any other offered hash.
TLS12_LEGACY_SIGNATURE_SCHEMES = [
    ("dsa_sha1_RESERVED", 0x0202),
    ("rsa_pkcs1_sha224", 0x0301),
    ("dsa_sha224", 0x0302),
    ("ecdsa_sha224", 0x0303),
    ("dsa_sha256_RESERVED", 0x0402),
    ("dsa_sha384_RESERVED", 0x0502),
    ("dsa_sha512_RESERVED", 0x0602),
]


def read_rows(path):
    contents = path.read_text(encoding="utf-8-sig")

    reader = csv.DictReader(io.StringIO(contents, newline=""))
    if not reader.fieldnames or not {"Value", "Description"}.issubset(
        reader.fieldnames
    ):
        raise ValueError(
            f"{path.name}: CSV must contain 'Value' and 'Description' columns"
        )

    for row_number, row in enumerate(reader, start=2):
        name = (row.get("Description") or "").strip()
        raw_value = (row.get("Value") or "").strip()
        yield row_number, name, raw_value


def read_csv(path):
    entries = []
    names = set()
    for row_number, name, raw_value in read_rows(path):
        if not name.startswith("TLS_") or name.endswith("_SCSV"):
            continue

        match = VALUE_PATTERN.fullmatch(raw_value)
        if match is None:
            raise ValueError(
                f"row {row_number}: invalid cipher-suite value {raw_value!r}"
            )

        if name in names:
            raise ValueError(f"row {row_number}: duplicate cipher-suite name {name!r}")
        names.add(name)

        value = (int(match.group(1), 16) << 8) | int(match.group(2), 16)
        entries.append((name, value))

    return entries


def read_groups_csv(path):
    entries = []
    names = set()
    for row_number, name, raw_value in read_rows(path):
        if name == "Unassigned" or name.startswith("Reserved"):
            continue
        if GROUP_RANGE_PATTERN.fullmatch(raw_value) and not name:
            continue

        if GROUP_VALUE_PATTERN.fullmatch(raw_value) is None:
            raise ValueError(f"row {row_number}: invalid group value {raw_value!r}")
        value = int(raw_value)
        if value > 0xFFFF:
            raise ValueError(
                f"row {row_number}: group value {raw_value!r} exceeds uint16"
            )

        if name.endswith(OBSOLETE_SUFFIX):
            name = name[: -len(OBSOLETE_SUFFIX)].strip()
        if not name:
            raise ValueError(f"row {row_number}: missing group name")
        if name in names:
            raise ValueError(f"row {row_number}: duplicate group name {name!r}")
        names.add(name)

        entries.append((name, value))

    return entries


def read_signature_schemes_csv(path):
    entries = []
    names = set()
    backward_compatibility_ranges = []
    for row_number, name, raw_value in read_rows(path):
        if name == BACKWARD_COMPATIBILITY:
            match = SIGNATURE_SCHEME_RANGE_PATTERN.fullmatch(raw_value)
            if match is not None:
                backward_compatibility_ranges.append(
                    (int(match.group(1), 16), int(match.group(2), 16))
                )
            else:
                match = SIGNATURE_SCHEME_VALUE_PATTERN.fullmatch(raw_value)
                if match is not None:
                    value = int(match.group(1), 16)
                    backward_compatibility_ranges.append((value, value))
        if not name or name == "Unassigned" or name.startswith("Reserved"):
            continue

        match = SIGNATURE_SCHEME_VALUE_PATTERN.fullmatch(raw_value)
        if match is None:
            raise ValueError(
                f"row {row_number}: invalid signature-scheme value {raw_value!r}"
            )
        if name in names:
            raise ValueError(
                f"row {row_number}: duplicate signature-scheme name {name!r}"
            )
        names.add(name)

        entries.append((name, int(match.group(1), 16)))

    return entries, backward_compatibility_ranges


def check_legacy_signature_schemes(backward_compatibility_ranges):
    for name, value in TLS12_LEGACY_SIGNATURE_SCHEMES:
        if not any(low <= value <= high for low, high in backward_compatibility_ranges):
            raise ValueError(
                f"TLS 1.2 legacy signature scheme {name} (0x{value:04X}) is not "
                f"listed as {BACKWARD_COMPATIBILITY!r} in the signature-scheme CSV"
            )


def generate_map(variable, entries, doc_lines, value_type="uint16"):
    quoted_names = [(json.dumps(name), value) for name, value in entries]
    key_width = max((len(name) + 1 for name, _ in quoted_names), default=0)
    lines = [*doc_lines, f"var {variable} = map[{value_type}]string{{"]
    for name, value in quoted_names:
        key = f"0x{value:04X}:"
        lines.append(f"\t{key}{' ' * (key_width - len(key) + 1)}{name},")
    lines.append("}")
    return lines


def generate_value_list(variable, entries, legacy_entries, doc_lines):
    values = sorted(value for _, value in [*entries, *legacy_entries])
    for value, next_value in zip(values, values[1:]):
        if value == next_value:
            raise ValueError(f"duplicate signature-scheme value 0x{value:04X}")
    lines = [*doc_lines, f"var {variable} = []utls.SignatureScheme{{"]
    for value in values:
        lines.append(f"\t0x{value:04X},")
    lines.append("}")
    return lines


def generate_cipher_suite_list(variable, entries, doc_lines):
    values = sorted(value for _, value in entries)
    lines = [*doc_lines, f"var {variable} = []uint16{{"]
    for value in values:
        lines.append(f"\t0x{value:04X},")
    lines.append("}")
    return lines


def generate_go(entries, group_entries, signature_scheme_entries):
    tls13_entries = [(name, value) for name, value in entries if "_WITH_" not in name]
    tls12_or_lower_entries = [
        (name, value) for name, value in entries if "_WITH_" in name
    ]
    if not tls13_entries or not tls12_or_lower_entries:
        raise ValueError(
            "cipher-suite registry must contain both TLS 1.3 and TLS 1.2-or-lower suites"
        )

    lines = [
        "// Code generated by scripts/gen_iana_cipher_suites.py; DO NOT EDIT.",
        "//",
        "// This file is auto-generated from three IANA TLS registries (CSV files in the",
        "// repository root):",
        "//",
        f"//   - TLS Cipher Suites: {CSV_PATH.name}, downloaded from",
        f"//     {CSV_URL}",
        f"//   - TLS Supported Groups: {GROUPS_CSV_PATH.name}, downloaded from",
        f"//     {GROUPS_CSV_URL}",
        f"//   - TLS SignatureScheme: {SIGNATURE_SCHEMES_CSV_PATH.name}, downloaded from",
        f"//     {SIGNATURE_SCHEMES_CSV_URL}",
        "//",
        "// To update, replace the CSVs and re-run the script instead of editing this",
        "// file:",
        "//",
        "//\tpython3 scripts/gen_iana_cipher_suites.py",
        "",
        "package model",
        "",
        "import (",
        '\t"maps"',
        '\t"slices"',
        "",
        '\tutls "github.com/refraction-networking/utls"',
        ")",
        "",
    ]
    lines.extend(
        generate_map(
            "AllIANACipherSuites",
            entries,
            [
                "// AllIANACipherSuites maps cipher-suite names to their values. It contains",
                "// every entry of tls-parameters-4.csv whose name starts with TLS_ and does",
                "// not end with _SCSV.",
            ],
        )
    )
    lines.append("")
    lines.extend(
        generate_map(
            "AllIANASupportedGroups",
            group_entries,
            [
                "// AllIANASupportedGroups maps group names to their IDs. It contains every",
                "// entry of tls-parameters-8.csv that is neither Unassigned nor Reserved.",
            ],
            value_type="utls.CurveID",
        )
    )
    lines.append("")
    lines.extend(
        generate_value_list(
            "AllIANASignatureSchemeValues",
            signature_scheme_entries,
            TLS12_LEGACY_SIGNATURE_SCHEMES,
            [
                "// AllIANASignatureSchemeValues lists every named value of",
                "// tls-signaturescheme.csv plus the TLS 1.2 pairs for DSA and SHA-224, which",
                "// the registry only lists as reserved (see the script for the reasoning).",
            ],
        )
    )
    lines.append("")
    lines.extend(
        [
            "// AllCipherSuites contains the cipher-suite values, sorted in ascending order.",
            "var AllCipherSuites = slices.Sorted(maps.Keys(AllIANACipherSuites))",
            "",
        ]
    )
    lines.extend(
        generate_cipher_suite_list(
            "AllTLS13CipherSuites",
            tls13_entries,
            [
                "// AllTLS13CipherSuites contains suites intended for TLS 1.3, sorted in ascending order.",
                "// The IANA names for these suites do not contain _WITH_.",
            ],
        )
    )
    lines.append("")
    lines.extend(
        generate_cipher_suite_list(
            "AllTLS12OrLowerCipherSuites",
            tls12_or_lower_entries,
            [
                "// AllTLS12OrLowerCipherSuites contains suites intended for TLS 1.2 or lower, sorted in ascending order.",
                "// The IANA names for these suites contain _WITH_.",
            ],
        )
    )
    lines.extend(
        [
            "",
            "// AllGroups contains the supported-group values, sorted in ascending order.",
            "var AllGroups = slices.Sorted(maps.Keys(AllIANASupportedGroups))",
            "",
            "// CipherSuitesForTLSVersion returns the cipher suites to offer in a ClientHello for the given TLS version.",
            "// TLS 1.3 gets all suites, so that a server without TLS 1.3 can still answer with a lower version.",
            "func CipherSuitesForTLSVersion(tlsVersion uint16) []uint16 {",
            "\tif tlsVersion == utls.VersionTLS13 {",
            "\t\treturn AllCipherSuites",
            "\t}",
            "\treturn AllTLS12OrLowerCipherSuites",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Generate the IANA TLS cipher-suite and supported-group maps and the "
            "signature-scheme value list in model/iana.go."
        )
    )
    parser.add_argument(
        "csv_file",
        nargs="?",
        type=Path,
        default=CSV_PATH,
        help=f"IANA cipher-suite CSV (default: {CSV_PATH.name} in the repository root)",
    )
    parser.add_argument(
        "groups_csv_file",
        nargs="?",
        type=Path,
        default=GROUPS_CSV_PATH,
        help=(
            "IANA supported-groups CSV "
            f"(default: {GROUPS_CSV_PATH.name} in the repository root)"
        ),
    )
    parser.add_argument(
        "signature_schemes_csv_file",
        nargs="?",
        type=Path,
        default=SIGNATURE_SCHEMES_CSV_PATH,
        help=(
            "IANA signature-scheme CSV "
            f"(default: {SIGNATURE_SCHEMES_CSV_PATH.name} in the repository root)"
        ),
    )
    args = parser.parse_args()

    try:
        entries = read_csv(args.csv_file)
        if not entries:
            raise ValueError("no matching cipher-suite entries found")
        group_entries = read_groups_csv(args.groups_csv_file)
        if not group_entries:
            raise ValueError("no matching supported-group entries found")
        signature_scheme_entries, backward_compatibility_ranges = (
            read_signature_schemes_csv(args.signature_schemes_csv_file)
        )
        if not signature_scheme_entries:
            raise ValueError("no matching signature-scheme entries found")
        check_legacy_signature_schemes(backward_compatibility_ranges)
        OUTPUT_PATH.write_text(
            generate_go(entries, group_entries, signature_scheme_entries),
            encoding="utf-8",
        )
    except (OSError, UnicodeError, csv.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(
        f"Wrote {len(entries)} cipher suites, {len(group_entries)} supported groups and "
        f"{len(signature_scheme_entries) + len(TLS12_LEGACY_SIGNATURE_SCHEMES)} "
        f"signature-scheme values to {OUTPUT_PATH}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
