import argparse
from pathlib import Path

from measurement_analysis.common import read_blocklist, read_results, read_targets, write_metrics
from measurement_analysis.task_3_1 import analyze as analyze_overview_cost
from measurement_analysis.task_3_2 import analyze as analyze_tls_versions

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

    rows = read_results(results_path)
    targets = read_targets(args.targets)
    blocklist = read_blocklist(args.blocklist)

    # Analyze overview cost metrics
    overview_cost_metrics = analyze_overview_cost(rows, targets, blocklist)
    write_metrics(overview_cost_output_path, overview_cost_metrics)
    for metric, value, _ in overview_cost_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {overview_cost_output_path}\n\n")

    # Analyze TLS version metrics
    tls_version_metrics = analyze_tls_versions(rows)
    write_metrics(tls_versions_output_path, tls_version_metrics)
    for metric, value, _ in tls_version_metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {tls_versions_output_path}\n\n")


if __name__ == "__main__":
    main()
