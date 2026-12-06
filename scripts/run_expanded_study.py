"""Fit candidates, freeze selection on validation, then score the new test once."""
from argparse import ArgumentParser
import json
from pathlib import Path

from disktriage.benchmark import benchmark
from disktriage.dataset import load_dataset
from disktriage.engine import Config, run
from disktriage.features import SCHEMA
from disktriage.integrity import write_manifest
from disktriage.ml import load_model, train
from disktriage.models import sha256_file


def study(root, output):
    root, output = Path(root).resolve(), Path(output).resolve()
    if output.exists(): raise ValueError("Choose a new experiment output directory")
    plan = json.loads((root / "plan.json").read_text())
    manifest = json.loads((root / "dataset.json").read_text())
    project = Path(__file__).resolve().parents[1]
    for group in ("train-a", "train-b", "validation", "test"):
        # The old test has already been inspected. It is development data now, never new test truth.
        manifest["cases"].append({"group": "legacy-" + group, "split": "train",
                                  "image": str(project / "demo/validation-v2/images" / (group + ".img")),
                                  "case": f"legacy-analysis/{group}/case.json",
                                  "labels": str(project / "demo/validation-v2/labels" / (group + ".json"))})
    (root / "expanded-dataset.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for entry in manifest["cases"]:
        folder = (root / entry["case"]).parent
        if folder.exists(): raise ValueError("Study analyses already exist; use a newly prepared study")
    output.mkdir(parents=True)
    # Analysis extracts bytes; it does not apply ML to test data during model selection.
    for entry in manifest["cases"]:
        print("Analyzing", entry["group"], flush=True)
        result = run(Config(str(root / entry["image"]), str((root / entry["case"]).parent)))
        if result["status"] not in {"completed", "completed_with_warnings"}: raise ValueError(result.get("error"))
    dataset = root / "expanded-dataset.json"
    candidates = []
    budget = plan["protocol"]["validation_fpr_budget"]
    for name, schema in (("expanded-v2", "content-v2"), ("expanded-v3", SCHEMA)):
        path = output / (name + ".json")
        training = train(dataset, path, max_validation_fpr=budget, feature_schema=schema)
        candidates.append({"name": name, "model": str(path), "sha256": sha256_file(path), "training": training})
    chosen = max(candidates, key=lambda c: (c["training"]["validation_metrics"]["recall"],
                 c["training"]["validation_metrics"]["precision"], c["training"]["validation_metrics"]["f1"],
                 c["name"] == "expanded-v2"))  # Prefer fewer features on an exact tie.
    selection = {"selected": chosen["name"], "selected_model_sha256": chosen["sha256"],
                 "selection_data": "validation only; no test predictions inspected", "max_validation_fpr": budget,
                 "plan_sha256": sha256_file(root / "plan.json"), "candidates": candidates}
    # This record exists before any held-out prediction, and is not changed afterwards.
    (output / "selection-before-test.json").write_text(json.dumps(selection, indent=2), encoding="utf-8")
    references = [("original-v2", project / "output/validation-v2/model.json")] + [(c["name"], Path(c["model"])) for c in candidates]
    scores = {}
    for name, model in references:
        result = benchmark(dataset, model, output / name)
        scores[name] = {"model_sha256": result["model_sha256"], "threshold": result["model_threshold"],
                        "coverage": result["coverage"], "evaluated_files": result["evaluated_files"],
                        "metrics": result["metrics"], "by_case": result["by_case"]}
        print(name, json.dumps(scores[name]["metrics"]["ml"]), flush=True)
    summary = {"selected_before_test": chosen["name"], "results": scores,
               "limitation": "Mixed public controls and staged modifications. This measures controlled concealment triage, not real-world maliciousness or theft detection.",
               "dataset_sha256": sha256_file(dataset), "sources_sha256": sha256_file(root / "sources/sources.json")}
    (output / "study.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_manifest(output)
    return summary


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("--root", default="demo/expanded-training")
    p.add_argument("--out", default="output/expanded-training")
    args = p.parse_args()
    study(args.root, args.out)
