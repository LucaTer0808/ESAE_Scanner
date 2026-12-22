import ipaddress
import statistics

from .common import TARGET_KEY, TLS_RESULT_COLUMNS, is_blocklisted


def analyze(
    rows: list[dict[str, str]],
    targets: set[TARGET_KEY],
    blocklist: list[ipaddress.IPv4Network],
) -> list[tuple[str, str, str]]:
    counts = [int(row["CH Count"]) for row in rows]
    probed_counts = [count for count in counts if count > 0]
    all_version_errors = sum(
        all((row[column] or "").strip().lower() == "error" for column in TLS_RESULT_COLUMNS)
        for row in rows
    )
    result_keys = {(row["IPv4"].strip(), row["Domain"].strip()) for row in rows}

    metrics = [
        ("targets_with_results", str(len(rows)), "Unique (IPv4, domain) rows in the results CSV."),
        ("targets_with_at_least_one_CH", str(len(probed_counts)), "Targets with CH Count > 0."),
        ("targets_with_zero_CH", str(len(rows) - len(probed_counts)), "Targets with CH Count = 0."),
        ("targets_error_for_all_TLS_versions", str(all_version_errors), "All four TLS version results equal 'error'; this can overlap with either CH-count category."),
        ("total_CHs", str(sum(counts)), "Sum of CH count across result rows."),
        ("mean_CHs_per_target_with_results", f"{statistics.mean(counts):.2f}" if counts else "0.00", "Total ClientHellos divided by targets with results, including zero-CH rows."),
        ("mean_CHs_per_target_with_at_least_one_CH", f"{statistics.mean(probed_counts):.2f}" if probed_counts else "N/A", "Mean among targets with CH Count > 0."),
    ]

    missing = targets - result_keys
    unexpected = result_keys - targets
    excluded = {target for target in targets if is_blocklisted(target[0], blocklist)}
    eligible = targets - excluded
    eligible_missing = eligible - result_keys
    eligible_with_results = eligible & result_keys
    eligible_with_CH = eligible & {
        (row["IPv4"].strip(), row["Domain"].strip())
        for row in rows
        if int(row["CH Count"]) > 0
    }
    eligible_error_targets = eligible & {
        (row["IPv4"].strip(), row["Domain"].strip())
        for row in rows
        if all(
            (row[column] or "").strip().lower() == "error"
            for column in TLS_RESULT_COLUMNS
        )
    }
    excluded_with_results = excluded & result_keys
    excluded_with_CH = excluded & {
        (row["IPv4"].strip(), row["Domain"].strip())
        for row in rows
        if int(row["CH Count"]) > 0
    }
    metrics.extend(
        [
            ("targets_in_assigned_input", str(len(targets)), "Unique targets in the assigned --targets CSV."),
            ("assigned_targets_matching_blocklist", str(len(excluded)), "Assigned targets excluded by the blocklist."),
            ("assigned_targets_eligible_for_scan", str(len(eligible)), "Assigned targets not matching the blocklist."),
            ("eligible_targets_with_results", str(len(eligible_with_results)), "Eligible assigned targets present in the results CSV."),
            ("eligible_targets_with_at_least_one_CH", str(len(eligible_with_CH)), "Eligible assigned targets with CH Count > 0; these were actively probed."),
            ("eligible_targets_with_zero_CH", str(len(eligible_with_results - eligible_with_CH)), "Eligible assigned targets with a results row but CH Count = 0."),
            ("eligible_targets_error_for_all_TLS_versions", str(len(eligible_error_targets)), "Eligible targets whose four TLS version results are all 'error'."),
            ("eligible_targets_without_results", str(len(eligible_missing)), "Eligible assigned targets absent from the results CSV; cause requires run records or logs."),
            ("blocklisted_targets_with_results", str(len(excluded_with_results)), "Blocklisted assigned targets that appear in results."),
            ("blocklisted_targets_with_at_least_one_CH", str(len(excluded_with_CH)), "Blocklisted assigned targets in results with CH Count > 0."),
            ("assigned_targets_without_results", str(len(missing)), "Assigned targets absent from results, including blocklisted targets."),
            ("results_not_in_assigned_input", str(len(unexpected)), "Results whose (IPv4, domain) pair is not in the assigned input."),
        ]
    )

    result_counts = {
        (row["IPv4"].strip(), row["Domain"].strip()): int(row["CH Count"])
        for row in rows
    }
    eligible_total_CH = sum(result_counts.get(target, 0) for target in eligible)
    metrics.append(
        (
            "mean_CHs_per_eligible_assigned_target",
            f"{eligible_total_CH / len(eligible):.2f}" if eligible else "N/A",
            "ClientHellos for eligible assigned targets divided by all eligible assigned targets, including targets with no results.",
        )
    )
    return metrics
