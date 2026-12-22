from .common import TLS_RESULT_COLUMNS

CIPHER_SUITE_COLUMNS = (
    ("TLS1.0 Result", "TLS1.0 Cipher Suites", "TLS1.0 Cipher Suite Error"),
    ("TLS1.1 Result", "TLS1.1 Cipher Suites", "TLS1.1 Cipher Suite Error"),
    ("TLS1.2 Result", "TLS1.2 Cipher Suites", "TLS1.2 Cipher Suite Error"),
    ("TLS1.3 Result", "TLS1.3 Cipher Suites", "TLS1.3 Cipher Suite Error"),
)
SUCCESSFUL_OUTCOMES = {"success", "abort", "downgrade"}
CATEGORIES = {
    "null": lambda suite: "NULL" in suite,
    "export": lambda suite: "EXPORT" in suite,
    "anonymous": lambda suite: "ANON" in suite,
    "rc4": lambda suite: "RC4" in suite,
}


def _cipher_suites(row: dict[str, str]) -> set[str]:
    suites = set()
    for _, list_column, _ in CIPHER_SUITE_COLUMNS:
        raw_value = (row[list_column] or "").strip()
        if raw_value.lower() in {"", "-", "indeterminable"}:
            continue
        values = [suite.strip().upper() for suite in raw_value.split(",")]
        if any(not suite for suite in values):
            raise ValueError(f"empty cipher suite in {list_column} for {row['Domain']}")
        suites.update(values)
    return suites


def _cipher_analysis_incomplete(row: dict[str, str]) -> bool:
    for result_column, list_column, error_column in CIPHER_SUITE_COLUMNS:
        if (row[result_column] or "").strip().lower() != "success":
            continue
        suites = (row[list_column] or "").strip()
        error = (row[error_column] or "").strip()
        if suites.lower() in {"", "-", "indeterminable"} or error not in {"", "-"}:
            return True
    return False


def analyze(rows: list[dict[str, str]]) -> list[tuple[str, str, str]]:
    """Count deprecated cipher-suite support for Task 3.5."""
    required = {
        column
        for result_column, list_column, error_column in CIPHER_SUITE_COLUMNS
        for column in (result_column, list_column, error_column)
    }
    if rows:
        missing = required.difference(rows[0])
        if missing:
            raise ValueError(f"missing required columns: {', '.join(sorted(missing))}")

    successfully_scanned = [
        row
        for row in rows
        if any(
            (row[column] or "").strip().lower() in SUCCESSFUL_OUTCOMES
            for column in TLS_RESULT_COLUMNS
        )
    ]
    supported_targets = {
        name: {
            (row["IPv4"].strip(), row["Domain"].strip())
            for row in successfully_scanned
            if any(classifier(suite) for suite in _cipher_suites(row))
        }
        for name, classifier in CATEGORIES.items()
    }
    supported_targets["any"] = set().union(*supported_targets.values())
    denominator = len(successfully_scanned)
    incomplete = sum(_cipher_analysis_incomplete(row) for row in successfully_scanned)

    metrics = [
        (
            "successfully_scanned_targets",
            str(denominator),
            "Targets with a non-error TLS result",
        ),
        (
            "targets_with_incomplete_cipher_analysis",
            str(incomplete),
            "Incomplete analysis for a supported version",
        ),
    ]
    for category in ("null", "export", "anonymous", "rc4", "any"):
        count = len(supported_targets[category])
        percentage = f"{100 * count / denominator:.2f}" if denominator else "N/A"
        metrics.extend(
            [
                (
                    f"{category}_targets",
                    str(count),
                    f"Targets with a {category} suite",
                ),
                (
                    f"{category}_percent",
                    percentage,
                    "Share of scanned targets",
                ),
            ]
        )
    return metrics
