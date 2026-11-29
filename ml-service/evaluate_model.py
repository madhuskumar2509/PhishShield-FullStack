"""Standalone evaluation & error-analysis report script for PhishShield ML models."""

import argparse
import json
from pathlib import Path

from train_model import ARTIFACTS_DIR, DEFAULT_DATASET_PATH, train_and_evaluate


def print_table(report: dict) -> None:
    print(f"\n=== PhishShield ML Evaluation ({report['modelVersion']}) ===")
    ds = report["dataset"]
    print(
        f"Dataset: {ds['name']} | Samples: {ds['totalSamples']} "
        f"(Duplicates/nulls removed: {ds['duplicatesRemoved']}) | "
        f"Unique domains: {ds['uniqueDomains']} | Overlap: {ds['domainOverlapCount']}"
    )
    print(f"Split: {ds['splitMethod']} -> {ds['trainSamples']} train / {ds['testSamples']} test")
    print(f"Selected Best Model: {report['selectedModel']}\n")

    header = f"{'Model':<22} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7} {'AUC':>7} {'FPR':>7} {'FNR':>7}"
    print(header)
    print("-" * len(header))
    for name, m in report["models"].items():
        marker = "*" if name == report["selectedModel"] else " "
        print(
            f"{marker}{name:<21} "
            f"{m['accuracy']:>7.4f} {m['precision']:>7.4f} {m['recall']:>7.4f} "
            f"{m['f1Score']:>7.4f} {m['rocAuc']:>7.4f} "
            f"{m['falsePositiveRate']:>7.4f} {m['falseNegativeRate']:>7.4f}"
        )

    best_cm = report["models"][report["selectedModel"]]["confusionMatrix"]
    print(
        f"\nConfusion Matrix ({report['selectedModel']}): "
        f"TN={best_cm['tn']}  FP={best_cm['fp']}  FN={best_cm['fn']}  TP={best_cm['tp']}"
    )
    print("\nTop 8 Features by Importance:")
    for item in report["featureImportance"][:8]:
        print(f"  - {item['feature']:<28} {item['importance']:.4f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate PhishShield ML models")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--json", action="store_true", help="Output raw JSON report")
    args = parser.parse_args()

    metrics_path = ARTIFACTS_DIR / "metrics.json"
    if args.dataset != DEFAULT_DATASET_PATH or not metrics_path.exists():
        report = train_and_evaluate(args.dataset)
    else:
        report = train_and_evaluate(args.dataset)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_table(report)
