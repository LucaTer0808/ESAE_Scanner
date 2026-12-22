import argparse
from pathlib import Path

from measurement_analysis.common import read_blocklist, read_results, read_targets, write_metrics
from measurement_analysis.task_3_1 import analyze as analyze_overview_cost
from measurement_analysis.task_3_2 import analyze as analyze_tls_versions
from measurement_analysis.task_3_3 import analyze as analyze_preferences
from measurement_analysis.task_3_4 import analyze as analyze_popular_parameters
from measurement_analysis.task_3_4 import write_rankings
from measurement_analysis.task_3_5 import analyze as analyze_deprecated_suites
from measurement_analysis.task_3_6 import analyze as analyze_configurations
from measurement_analysis.task_3_6 import write_configurations
from measurement_analysis.task_3_7 import analyze as analyze_consistency
from measurement_analysis.task_3_7 import write_differences

REPO_ROOT = Path(__file__).resolve().parents[1]
ANALYSIS_RESULTS_DIR = REPO_ROOT / "analysis_results"

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets", type=Path, required=True)
    parser.add_argument("--blocklist", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    results_path = REPO_ROOT / "result.csv"
    overview_cost_output_path = ANALYSIS_RESULTS_DIR / "overview_cost.csv"
    tls_versions_output_path = ANALYSIS_RESULTS_DIR / "tls_versions.csv"
    preferences_output_path = ANALYSIS_RESULTS_DIR / "preferences.csv"
    popular_parameters_output_path = ANALYSIS_RESULTS_DIR / "popular_parameters.csv"
    popular_parameters_summary_path = (
        ANALYSIS_RESULTS_DIR / "popular_parameters_summary.csv"
    )
    deprecated_suites_output_path = (
        ANALYSIS_RESULTS_DIR / "deprecated_cipher_suites.csv"
    )
    configurations_output_path = ANALYSIS_RESULTS_DIR / "configurations.csv"
    configurations_summary_path = ANALYSIS_RESULTS_DIR / "configurations_summary.csv"
    consistency_summary_path = ANALYSIS_RESULTS_DIR / "consistency_summary.csv"
    consistency_differences_path = ANALYSIS_RESULTS_DIR / "consistency_differences.csv"

    rows = read_results(results_path)
    targets = read_targets(args.targets)
    blocklist = read_blocklist(args.blocklist)

    # Analyze overview cost metrics
    overview_cost_metrics = analyze_overview_cost(rows, targets, blocklist)
    write_metrics(overview_cost_output_path, overview_cost_metrics)
    for metric, value, _ in overview_cost_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {overview_cost_output_path}\n____________________________________\n")

    # Analyze TLS version metrics
    tls_version_metrics = analyze_tls_versions(rows)
    write_metrics(tls_versions_output_path, tls_version_metrics)
    for metric, value, _ in tls_version_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {tls_versions_output_path}\n____________________________________\n")

    # Analyze preference metrics
    preference_metrics = analyze_preferences(rows)
    write_metrics(preferences_output_path, preference_metrics)
    for metric, value, _ in preference_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {preferences_output_path}\n____________________________________\n")

    # Analyze popular parameters
    rankings, ranking_summary = analyze_popular_parameters(rows)
    write_rankings(popular_parameters_output_path, rankings)
    write_metrics(popular_parameters_summary_path, ranking_summary)
    for metric, value, _ in ranking_summary:
        print(f"{metric}: {value}")
    print(f"\nWrote {popular_parameters_output_path}")
    print(f"Wrote {popular_parameters_summary_path}\n____________________________________\n")

    # Analyze deprecated cipher suites
    deprecated_suite_metrics = analyze_deprecated_suites(rows)
    write_metrics(deprecated_suites_output_path, deprecated_suite_metrics)
    for metric, value, _ in deprecated_suite_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {deprecated_suites_output_path}\n____________________________________\n")

    # Analyze configurations
    configurations, configuration_summary = analyze_configurations(rows)
    write_configurations(configurations_output_path, configurations)
    write_metrics(configurations_summary_path, configuration_summary)
    for metric, value, _ in configuration_summary:
        print(f"{metric}: {value}")
    print(f"\nWrote {configurations_output_path}")
    print(f"Wrote {configurations_summary_path}\n____________________________________\n")

    # Analyze repeated scan consistency
    second_run_rows = read_results(REPO_ROOT / "results_second_run.csv")
    consistency_summary, consistency_differences = analyze_consistency(
        rows, second_run_rows
    )
    write_metrics(consistency_summary_path, consistency_summary)
    write_differences(consistency_differences_path, consistency_differences)
    for metric, value, _ in consistency_summary:
        print(f"{metric}: {value}")
    print(f"\nWrote {consistency_summary_path}")
    print(f"Wrote {consistency_differences_path}\n____________________________________\n")


if __name__ == "__main__":
    main()
