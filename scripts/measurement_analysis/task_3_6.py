import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from .common import TLS_RESULT_COLUMNS
from .task_3_5 import CIPHER_SUITE_COLUMNS, SUCCESSFUL_OUTCOMES


def _parse_parameters(value: str) -> list[str] | None:
    value = (value or "").strip()
    if value.lower() in {"", "-", "indeterminable"}:
        return None
    parameters = [item.strip() for item in value.split(",")]
    if any(not item for item in parameters):
        raise ValueError("empty parameter in configuration list")
    if len(parameters) != len(set(parameters)):
        raise ValueError("duplicate parameter in configuration list")
    return parameters


def _canonical_parameters(parameters: list[str], preference: str) -> list[str]:
    if preference.strip().lower() == "server preference":
        return parameters
    return sorted(parameters, key=lambda value: (value.casefold(), value))


def _configuration(row: dict[str, str]) -> tuple[str, bool]:
    versions = {}
    complete = True

    for result_column, list_column, error_column in CIPHER_SUITE_COLUMNS:
        version = result_column.removesuffix(" Result")
        outcome = (row[result_column] or "").strip().lower()
        version_data = {"outcome": outcome}
        if outcome == "success":
            parameters = _parse_parameters(row[list_column])
            error = (row[error_column] or "").strip()
            preference = (row[f"{version} Cipher Suite Preference"] or "").strip()
            analysis_complete = parameters is not None and error in {"", "-"}
            complete = complete and analysis_complete
            version_data["cipher_suites"] = {
                "analysis": "complete" if analysis_complete else "incomplete",
                "preference": preference.lower() or "unknown",
                "values": (
                    _canonical_parameters(parameters, preference)
                    if parameters is not None
                    else []
                ),
            }
        elif outcome == "error" or outcome not in {"abort", "downgrade"}:
            complete = False
        versions[version] = version_data

    tls13_outcome = versions["TLS1.3"]["outcome"]
    groups_data = {"analysis": "not_applicable", "preference": "not_applicable", "values": []}
    if tls13_outcome == "success":
        groups = _parse_parameters(row["TLS1.3 Supported Groups"])
        group_error = (row["TLS1.3 Group Analysis Error"] or "").strip()
        group_preference = (row["TLS1.3 Group Preference"] or "").strip()
        groups_complete = groups is not None and group_error in {"", "-"}
        complete = complete and groups_complete
        groups_data = {
            "analysis": "complete" if groups_complete else "incomplete",
            "preference": group_preference.lower() or "unknown",
            "values": (
                _canonical_parameters(groups, group_preference)
                if groups is not None
                else []
            ),
        }

    configuration = {
        "analysis_complete": complete,
        "tls_versions": versions,
        "tls13_supported_groups": groups_data,
    }
    return (
        json.dumps(configuration, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        complete,
    )


def analyze(
    rows: list[dict[str, str]],
) -> tuple[list[tuple[int, str, int, str, str]], list[tuple[str, str, str]]]:
    """Count distinct measured configurations and rank them by frequency."""
    required = {
        column
        for result_column, list_column, error_column in CIPHER_SUITE_COLUMNS
        for column in (result_column, list_column, error_column)
    } | {
        "TLS1.0 Cipher Suite Preference",
        "TLS1.1 Cipher Suite Preference",
        "TLS1.2 Cipher Suite Preference",
        "TLS1.3 Cipher Suite Preference",
        "TLS1.3 Supported Groups",
        "TLS1.3 Group Preference",
        "TLS1.3 Group Analysis Error",
    }
    if rows:
        missing = required.difference(rows[0])
        if missing:
            raise ValueError(f"missing required columns: {', '.join(sorted(missing))}")

    configurations = defaultdict(lambda: {"count": 0, "complete": False})
    successfully_scanned = 0
    incomplete_targets = 0
    for row in rows:
        if not any(
            (row[column] or "").strip().lower() in SUCCESSFUL_OUTCOMES
            for column in TLS_RESULT_COLUMNS
        ):
            continue
        successfully_scanned += 1
        canonical, complete = _configuration(row)
        if not complete:
            incomplete_targets += 1
        entry = configurations[canonical]
        entry["count"] += 1
        entry["complete"] = complete

    ranked = sorted(
        configurations.items(),
        key=lambda item: (-item[1]["count"], item[0]),
    )
    complete_ranked = [
        item for item in ranked if item[1]["complete"]
    ]
    configuration_rows = [
        (
            rank,
            hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            entry["count"],
            "yes" if entry["complete"] else "no",
            canonical,
        )
        for rank, (canonical, entry) in enumerate(ranked, start=1)
    ]
    top_count = ranked[0][1]["count"] if ranked else 0
    top_share = (
        f"{100 * top_count / successfully_scanned:.2f}"
        if successfully_scanned
        else "N/A"
    )
    complete_targets = successfully_scanned - incomplete_targets
    most_common_complete = complete_ranked[0] if complete_ranked else None
    most_common_complete_count = (
        most_common_complete[1]["count"] if most_common_complete else 0
    )
    complete_share = (
        f"{100 * most_common_complete_count / complete_targets:.2f}"
        if complete_targets
        else "N/A"
    )
    summary = [
        (
            "successfully_scanned_targets",
            str(successfully_scanned),
            "Targets with a non-error TLS result",
        ),
        (
            "targets_with_incomplete_configuration",
            str(incomplete_targets),
            "Targets with partial analysis",
        ),
        (
            "targets_with_complete_configuration",
            str(complete_targets),
            "Targets with complete analysis",
        ),
        (
            "distinct_configurations",
            str(len(configurations)),
            "Unique observed configurations",
        ),
        (
            "distinct_complete_configurations",
            str(len(complete_ranked)),
            "Unique complete configurations",
        ),
        (
            "distinct_incomplete_configurations",
            str(len(ranked) - len(complete_ranked)),
            "Unique partial configurations",
        ),
        (
            "most_common_configuration_targets",
            str(top_count),
            "Targets in the top configuration",
        ),
        (
            "most_common_configuration_percent",
            top_share,
            "Top configuration share",
        ),
        (
            "most_common_complete_configuration_targets",
            str(most_common_complete_count),
            "Targets in the top complete configuration",
        ),
        (
            "most_common_complete_configuration_percent",
            complete_share,
            "Top complete configuration share",
        ),
    ]
    return configuration_rows, summary


def write_configurations(
    path: Path,
    configurations: list[tuple[int, str, int, str, str]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(
            (
                "rank",
                "configuration_id",
                "target_count",
                "complete",
                "configuration",
            )
        )
        writer.writerows(configurations)
