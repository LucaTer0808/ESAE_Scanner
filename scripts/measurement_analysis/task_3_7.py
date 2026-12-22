import csv
import re
from pathlib import Path

from .common import TLS_RESULT_COLUMNS, TARGET_KEY

KEY_COLUMNS = ("IPv4", "Domain")
DIAGNOSTIC_COLUMNS = {
    "TLS1.0 Cipher Suite Error",
    "TLS1.1 Cipher Suite Error",
    "TLS1.2 Cipher Suite Error",
    "TLS1.3 Cipher Suite Error",
    "TLS1.3 Group Analysis Error",
}
PREFERENCE_COLUMNS = {
    "TLS1.0 Cipher Suite Preference",
    "TLS1.1 Cipher Suite Preference",
    "TLS1.2 Cipher Suite Preference",
    "TLS1.3 Cipher Suite Preference",
    "TLS1.3 Group Preference",
}
LIST_PREFERENCE_COLUMNS = {
    "TLS1.0 Cipher Suites": "TLS1.0 Cipher Suite Preference",
    "TLS1.1 Cipher Suites": "TLS1.1 Cipher Suite Preference",
    "TLS1.2 Cipher Suites": "TLS1.2 Cipher Suite Preference",
    "TLS1.3 Cipher Suites": "TLS1.3 Cipher Suite Preference",
    "TLS1.3 Supported Groups": "TLS1.3 Group Preference",
}
REQUIRED_COLUMNS = (
    set(KEY_COLUMNS)
    | {"CH Count", *TLS_RESULT_COLUMNS}
    | DIAGNOSTIC_COLUMNS
    | PREFERENCE_COLUMNS
    | set(LIST_PREFERENCE_COLUMNS)
    | {
        "TLS Error Behavior",
        "Cipher Suite Error Behavior",
        "Group Error Behavior",
        "SCSV status",
    }
)


def _key(row: dict[str, str]) -> TARGET_KEY:
    return tuple((row[column] or "").strip() for column in KEY_COLUMNS)


def _normalized_value(field: str, row: dict[str, str]) -> object:
    value = (row[field] or "").strip()
    if field in LIST_PREFERENCE_COLUMNS:
        parameters = [item.strip().casefold() for item in value.split(",")]
        preference = (
            row[LIST_PREFERENCE_COLUMNS[field]] or ""
        ).strip().casefold()
        if preference != "server preference":
            parameters.sort()
        return tuple(parameters)
    if field in PREFERENCE_COLUMNS or field in TLS_RESULT_COLUMNS or field == "SCSV status":
        return value.casefold()
    if field == "CH Count":
        return int(value)
    return value


def _error_reason(value: str) -> str:
    text = (value or "").strip().casefold()
    if text in {"", "-"}:
        return "none"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "unreachable" in text:
        return "unreachable"
    if "connection refused" in text:
        return "connection refused"
    if "connection reset" in text or "reset by peer" in text:
        return "connection reset"
    if "remote error" in text:
        return "remote TLS error"
    return re.sub(r"\s+", " ", text)


def analyze(
    first_rows: list[dict[str, str]],
    second_rows: list[dict[str, str]],
) -> tuple[list[tuple[str, str, str]], list[tuple[str, ...]]]:
    """Compare repeated targets, measured results, and scanner diagnostics."""
    for rows in (first_rows, second_rows):
        if rows:
            missing = REQUIRED_COLUMNS.difference(rows[0])
            if missing:
                raise ValueError(f"missing required columns: {', '.join(sorted(missing))}")

    if first_rows and second_rows and set(first_rows[0]) != set(second_rows[0]):
        raise ValueError("the two result files have different CSV columns")

    first = {_key(row): row for row in first_rows}
    second = {_key(row): row for row in second_rows}
    common = first.keys() & second.keys()
    first_only = first.keys() - second.keys()
    second_only = second.keys() - first.keys()
    fields = sorted((set(first_rows[0]) if first_rows else set(second_rows[0])) - set(KEY_COLUMNS)) if first_rows or second_rows else []

    differences: list[tuple[str, ...]] = []
    targets_with_raw_changes = set()
    targets_with_measurement_changes = set()
    targets_with_diagnostic_changes = set()
    targets_with_error_reason_changes = set()
    targets_with_cost_changes = set()
    changed_fields = set()

    for target in sorted(common):
        first_row = first[target]
        second_row = second[target]
        for field in fields:
            first_value = first_row.get(field, "") or ""
            second_value = second_row.get(field, "") or ""
            if first_value == second_value:
                continue

            targets_with_raw_changes.add(target)
            changed_fields.add(field)
            if field == "CH Count":
                difference_type = "clienthello_count"
                targets_with_cost_changes.add(target)
            elif field in DIAGNOSTIC_COLUMNS:
                difference_type = "analysis_error"
                targets_with_diagnostic_changes.add(target)
                if _error_reason(first_value) != _error_reason(second_value):
                    targets_with_error_reason_changes.add(target)
            elif (
                field in LIST_PREFERENCE_COLUMNS
                and _normalized_value(field, first_row)
                == _normalized_value(field, second_row)
            ):
                difference_type = "equivalent_list_order"
            else:
                difference_type = "measured_result"
                if _normalized_value(field, first_row) != _normalized_value(
                    field, second_row
                ):
                    targets_with_measurement_changes.add(target)

            first_reason = _error_reason(first_value) if field in DIAGNOSTIC_COLUMNS else ""
            second_reason = _error_reason(second_value) if field in DIAGNOSTIC_COLUMNS else ""
            differences.append(
                (
                    difference_type,
                    target[0],
                    target[1],
                    field,
                    first_value,
                    second_value,
                    first_reason,
                    second_reason,
                )
            )

    for target in sorted(second_only):
        differences.append(
            ("not_in_first_run", target[0], target[1], "", "", "", "", "")
        )

    only_diagnostic_changes = (
        targets_with_diagnostic_changes
        - targets_with_measurement_changes
        - targets_with_cost_changes
    )
    summary = [
        ("first_run_targets", str(len(first)), "Targets in first run"),
        ("second_run_targets", str(len(second)), "Targets in repeated run"),
        ("targets_compared", str(len(common)), "Targets in both runs"),
        ("targets_not_repeated", str(len(first_only)), "First-run targets not repeated"),
        ("repeat_targets_not_in_first_run", str(len(second_only)), "Repeated targets missing from first run"),
        ("targets_with_any_field_difference", str(len(targets_with_raw_changes)), "Targets with any changed field"),
        ("targets_with_measured_result_difference", str(len(targets_with_measurement_changes)), "Targets with changed TLS result or property"),
        ("targets_with_analysis_error_difference", str(len(targets_with_diagnostic_changes)), "Targets with changed analysis-error text"),
        ("targets_with_error_reason_difference", str(len(targets_with_error_reason_changes)), "Targets with changed error category"),
        ("targets_with_only_analysis_error_differences", str(len(only_diagnostic_changes)), "Targets with only error-text changes"),
        ("targets_with_clienthello_count_difference", str(len(targets_with_cost_changes)), "Targets with changed CH count"),
        ("changed_csv_fields", str(len(changed_fields)), "Distinct fields that changed"),
    ]
    return summary, differences


def write_differences(path: Path, differences: list[tuple[str, ...]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(
            (
                "difference_type",
                "IPv4",
                "Domain",
                "field",
                "first_value",
                "second_value",
                "first_error_reason",
                "second_error_reason",
            )
        )
        writer.writerows(differences)
