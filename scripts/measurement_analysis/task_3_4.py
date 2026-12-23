import csv
from collections import Counter, defaultdict
from pathlib import Path

CIPHER_SUITES = (
    (
        "TLS1.0 Cipher Suites",
        "TLS1.0 Cipher Suite Preference",
        "TLS1.0 Cipher Suite Error",
    ),
    (
        "TLS1.1 Cipher Suites",
        "TLS1.1 Cipher Suite Preference",
        "TLS1.1 Cipher Suite Error",
    ),
    (
        "TLS1.2 Cipher Suites",
        "TLS1.2 Cipher Suite Preference",
        "TLS1.2 Cipher Suite Error",
    ),
    (
        "TLS1.3 Cipher Suites",
        "TLS1.3 Cipher Suite Preference",
        "TLS1.3 Cipher Suite Error",
    ),
)
SUPPORTED_GROUPS = (
    "TLS1.3 Supported Groups",
    "TLS1.3 Group Preference",
    "TLS1.3 Group Analysis Error",
)


def _read_priority_list(
    row: dict[str, str],
    columns: tuple[str, str, str],
) -> tuple[list[str] | None, str]:
    list_column, preference_column, error_column = columns
    raw_parameters = (row[list_column] or "").strip()
    if raw_parameters.lower() in {"", "-", "indeterminable"}:
        return None, "no_list"

    parameters = [item.strip() for item in raw_parameters.split(",")]
    if any(not item for item in parameters):
        raise ValueError(f"empty parameter in {list_column} for {row['Domain']}")
    if len(parameters) != len(set(parameters)):
        raise ValueError(f"duplicate parameter in {list_column} for {row['Domain']}")

    error = (row[error_column] or "").strip()
    if error not in {"", "-"}:
        return None, "incomplete"

    preference = (row[preference_column] or "").strip().lower()
    if preference == "server preference" or len(parameters) == 1:
        return parameters, "ordered"
    if preference == "client preference":
        return None, "unordered"
    return None, "unranked"


def _collect_target_lists(
    rows: list[dict[str, str]],
    columns: tuple[str, str, str],
) -> tuple[list[list[str]], Counter[str]]:
    priority_lists = []
    statuses: Counter[str] = Counter()
    for row in rows:
        parameters, status = _read_priority_list(row, columns)
        statuses[status] += 1
        if parameters is not None:
            priority_lists.append(parameters)
    return priority_lists, statuses


def _collect_cipher_lists(
    rows: list[dict[str, str]],
) -> tuple[list[list[str]], Counter[str], int, int]:
    priority_lists = []
    statuses: Counter[str] = Counter()
    version_lists_used = 0
    duplicates_removed = 0

    for row in rows:
        combined = []
        seen = set()
        for columns in reversed(CIPHER_SUITES):
            parameters, status = _read_priority_list(row, columns)
            statuses[status] += 1
            if parameters is None:
                continue
            version_lists_used += 1
            for parameter in parameters:
                if parameter in seen:
                    duplicates_removed += 1
                    continue
                seen.add(parameter)
                combined.append(parameter)
        if combined:
            priority_lists.append(combined)

    return priority_lists, statuses, version_lists_used, duplicates_removed


def _rank(
    parameter_type: str,
    priority_lists: list[list[str]],
) -> list[tuple[str, int, str, str, int]]:
    scores: defaultdict[str, float] = defaultdict(float)
    list_counts: Counter[str] = Counter()

    for parameters in priority_lists:
        for position, parameter in enumerate(parameters, start=1):
            scores[parameter] += 1 / position
            list_counts[parameter] += 1

    ordered = sorted(scores.items(), key=lambda item: (-item[1], item[0].casefold(), item[0]))
    return [
        (parameter_type, rank, parameter, f"{score:.6f}", list_counts[parameter])
        for rank, (parameter, score) in enumerate(ordered, start=1)
    ]


def analyze(
    rows: list[dict[str, str]],
) -> tuple[list[tuple[str, int, str, str, int]], list[tuple[str, str, str]]]:
    """Rank cipher suites and groups with the Dowdall rule."""
    required = {
        column
        for list_column, preference_column, error_column in CIPHER_SUITES
        for column in (list_column, preference_column, error_column)
    } | set(SUPPORTED_GROUPS)
    missing = required.difference(rows[0]) if rows else set()
    if missing:
        raise ValueError(f"missing required columns: {', '.join(sorted(missing))}")

    cipher_lists, cipher_statuses, version_lists_used, duplicates_removed = (
        _collect_cipher_lists(rows)
    )
    group_lists, group_statuses = _collect_target_lists(rows, SUPPORTED_GROUPS)

    cipher_rankings = _rank("cipher_suite", cipher_lists)
    group_rankings = _rank("supported_group", group_lists)
    rankings = [*cipher_rankings, *group_rankings]

    summary = [
        ("dowdall_rule", "sum of 1/rank", "Each target list contributes 1 divided by parameter rank"),
        ("cipher_suite_version_order", "TLS 1.3, 1.2, 1.1, 1.0", "Cipher-suite lists combined in descending TLS version order"),
        ("cipher_suite_priority_lists_used", str(len(cipher_lists)), "Target-level lists used for scoring"),
        ("cipher_suite_version_lists_used", str(version_lists_used), "Ordered version-specific lists included"),
        ("cipher_suite_duplicates_removed", str(duplicates_removed), "Suites repeated across versions kept once per target"),
        ("cipher_suite_unordered_sets_excluded", str(cipher_statuses["unordered"]), "Client-preference sets excluded from ranking"),
        ("cipher_suite_incomplete_lists_excluded", str(cipher_statuses["incomplete"]), "Lists with an analysis error excluded from ranking"),
        ("cipher_suite_unranked_lists_excluded", str(cipher_statuses["unranked"]), "Lists without a known order excluded from ranking"),
        ("distinct_cipher_suites_ranked", str(len(cipher_rankings)), "Distinct cipher suites in the ranking"),
        ("supported_group_priority_lists_used", str(len(group_lists)), "Target-level lists used for scoring"),
        ("supported_group_unordered_sets_excluded", str(group_statuses["unordered"]), "Client-preference sets excluded from ranking"),
        ("supported_group_incomplete_lists_excluded", str(group_statuses["incomplete"]), "Lists with an analysis error excluded from ranking"),
        ("supported_group_unranked_lists_excluded", str(group_statuses["unranked"]), "Lists without a known order excluded from ranking"),
        ("distinct_supported_groups_ranked", str(len(group_rankings)), "Distinct groups in the ranking"),
        ("tie_breaker", "parameter name", "Alphabetical order when scores are equal"),
    ]
    return rankings, summary


def write_rankings(
    path: Path,
    rankings: list[tuple[str, int, str, str, int]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(
            ("parameter_type", "rank", "parameter", "dowdall_score", "priority_lists")
        )
        writer.writerows(rankings)
