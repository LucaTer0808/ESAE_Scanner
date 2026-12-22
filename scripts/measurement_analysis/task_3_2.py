from .common import TLS_RESULT_COLUMNS

TLS_OUTCOMES = ("success", "abort", "downgrade")
ALL_STATUSES = {*TLS_OUTCOMES, "error"}


def analyze(rows: list[dict[str, str]]) -> list[tuple[str, str, str]]:
    """Return TLS-version outcome counts and percentages for Task 3.2."""
    metrics = []
    total_targets = len(rows)

    for column in TLS_RESULT_COLUMNS:
        version = column.removesuffix(" Result")
        counts = {outcome: 0 for outcome in ALL_STATUSES}
        unclassified = 0

        for row in rows:
            outcome = (row[column] or "").strip().lower()
            if outcome in counts:
                counts[outcome] += 1
            else:
                unclassified += 1

        denominator = sum(counts[outcome] for outcome in TLS_OUTCOMES)
        prefix = version.lower().replace(".", "_")
        metrics.append(
            (
                f"{prefix}_classified_targets",
                str(denominator),
                f"Valid {version} outcomes: success, abort, or downgrade",
            )
        )
        for outcome in TLS_OUTCOMES:
            percentage = (
                f"{100 * counts[outcome] / denominator:.2f}"
                if denominator
                else "N/A"
            )
            metrics.extend(
                [
                    (
                        f"{prefix}_{outcome}_count",
                        str(counts[outcome]),
                        f"Targets with {outcome} for {version}",
                    ),
                    (
                        f"{prefix}_{outcome}_percent",
                        percentage,
                        f"{outcome.capitalize()} as a percent of valid {version} outcomes",
                    ),
                ]
            )

        error_percentage = (
            f"{100 * counts['error'] / total_targets:.2f}"
            if total_targets
            else "N/A"
        )
        metrics.extend(
            [
                (
                    f"{prefix}_error_count",
                    str(counts["error"]),
                    f"Targets with an error for {version}",
                ),
                (
                    f"{prefix}_error_percent_all_results",
                    error_percentage,
                    "Errors as a percent of all result rows",
                ),
                (
                    f"{prefix}_unclassified_count",
                    str(unclassified),
                    f"Blank or unrecognized {version} results",
                ),
            ]
        )

    return metrics
