import argparse
from pathlib import Path

from measurement_analysis.common import read_blocklist, read_results, read_targets, write_metrics
from measurement_analysis.task_3_1 import analyze as analyze_overview_cost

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
    output_path = ANALYSIS_RESULTS_DIR / "overview_cost.csv"

    rows = read_results(results_path)
    targets = read_targets(args.targets)
    blocklist = read_blocklist(args.blocklist)
    metrics = analyze_overview_cost(rows, targets, blocklist)
    write_metrics(output_path, metrics)
    for metric, value, _ in metrics:
        print(f"{metric}: {value}")
    print(f"\nWrote {output_path}")


if __name__ == "__main__":
    main()
