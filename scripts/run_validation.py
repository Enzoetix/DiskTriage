"""Analyze the four new images, train without test access, and benchmark the frozen model."""
import argparse
import json
from pathlib import Path
import sys

from disktriage.benchmark import benchmark
from disktriage.engine import Config, run
from disktriage.ml import train


def validate(dataset, output):
    dataset = Path(dataset).resolve(strict=True)
    output = Path(output).resolve()
    manifest = json.loads(dataset.read_text(encoding="utf-8"))
    if output.exists():
        raise ValueError("Choose a new validation output directory")
    # Preflight every path before starting any analysis.
    for case in manifest["cases"]:
        if (dataset.parent / case["case"]).parent.exists():
            raise ValueError("Dataset analysis directories already exist; use a newly generated dataset")
        if not (dataset.parent / case["image"]).is_file():
            raise ValueError("A declared image is missing")
    output.mkdir(parents=True)
    for case in manifest["cases"]:
        print(f"Analyzing {case['group']} ({case['split']})...", flush=True)
        result = run(Config(str(dataset.parent / case["image"]), str((dataset.parent / case["case"]).parent)))
        if result["status"] not in {"completed", "completed_with_warnings"}:
            raise ValueError(f"Analysis failed: {case['group']}: {result.get('error', result['status'])}")
    training = train(dataset, output / "model.json")
    result = benchmark(dataset, output / "model.json", output / "comparison")
    (output / "training.json").write_text(json.dumps(training, indent=2), encoding="utf-8")
    print(json.dumps({"metrics": result["metrics"], "coverage": result["coverage"],
                      "report": str(output / "comparison/report.html")}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    try:
        validate(args.dataset, args.out)
    except (ValueError, OSError) as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
