"""Compare frozen rules, ML, and their union on held-out labelled images."""
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .dataset import load_dataset
from .ml import classification_metrics, load_model, predict
from .integrity import write_manifest


def rule_score(findings):
    weights = {}
    for finding in findings:
        if finding["rule"] != "ml_classifier":
            weights[finding["rule"]] = max(weights.get(finding["rule"], 0), finding["score"])
    return min(100, sum(weights.values()))


def compare(rows, model):
    eligible = [r for r in rows if r["eligible"]]
    if not eligible:
        raise ValueError("Evaluation needs at least one fully scanned label")
    decisions = []
    for row in eligible:
        probability = predict(model, row["file"])
        score = rule_score(row["findings"])
        ml_hit = probability >= model["threshold"]
        decisions.append({"group": row["group"], "path": row["file"]["path"], "label": row["label"],
                          "reason": row["reason"], "sha256": row["file"]["sha256"],
                          "rules": int(score > 0), "ml": int(ml_hit), "hybrid": int(score > 0 or ml_hit),
                          "rules_score": score, "ml_score": probability * 100,
                          "hybrid_score": min(100, score + (30 if ml_hit else 0))})
    metrics = {}
    for mode in ("rules", "ml", "hybrid"):
        metrics[mode] = classification_metrics([d["label"] for d in decisions], [d[mode] for d in decisions])
        # Stable tie handling is explicit and does not use ground-truth labels.
        ranked = sorted(decisions, key=lambda d: (-d[mode + "_score"], d["group"], d["path"]))
        for k in (5, 10, 20):
            top = ranked[:k]
            hits = sum(d["label"] for d in top)
            metrics[mode][f"precision_at_{k}"] = hits / len(top)
            positives = sum(d["label"] for d in decisions)
            metrics[mode][f"recall_at_{k}"] = hits / positives if positives else None
    return {"metrics": metrics, "labelled_files": len(rows), "evaluated_files": len(eligible),
            "coverage": len(eligible) / len(rows) if rows else 0,
            "excluded": [{"group": r["group"], "path": r["file"]["path"], "label": r["label"],
                          "reason": r["file"]["content_status"]} for r in rows if not r["eligible"]],
            "decisions": decisions}


def benchmark(dataset_path, model_path, output):
    destination = Path(output)
    if destination.exists():
        raise ValueError("Benchmark output directory already exists")
    model = load_model(model_path)
    # Load every split to check image/content leakage, but score only held-out test cases.
    dataset = load_dataset(dataset_path)
    development = model.get("training", {})
    development_images = {c["image_sha256"] for c in development.get("cases", [])}
    development_content = set(development.get("development_content_sha256", []))
    development_families = set(development.get("development_families", []))
    if not development_images or not development_content:
        raise ValueError("Benchmark requires a model with training provenance")
    test = [r for r in dataset["rows"] if r["split"] == "test"]
    if not test:
        raise ValueError("Dataset has no held-out test cases")
    if {r["label"] for r in test if r["eligible"]} != {0, 1}:
        raise ValueError("Held-out benchmark needs fully scanned positive and negative labels")
    if any(r["image_sha256"] in development_images or r["file"].get("sha256") in development_content for r in test):
        raise ValueError("Test data overlaps the model's training/validation provenance")
    if any(r.get("family") in development_families for r in test if r.get("family")):
        raise ValueError("Test source families overlap the model's development families")
    result = compare(test, model)
    result.update({"schema": "disktriage-benchmark-v2", "description": dataset["description"],
                   "model_sha256": model["sha256"], "model_threshold": model["threshold"],
                   "dataset_manifest_sha256": dataset["manifest_sha256"], "cases": dataset["cases"],
                   "threshold_policy": "Frozen validation threshold. Rules flag any nonzero score. Hybrid is rules OR ML.",
                   "limitation": "Scenario-labelled evaluation. Synthetic results do not establish performance on real investigations. Unscanned labels are excluded, never counted as true negatives.",
                   "ranking_policy": "Descending score, then group/path for ties. Top-k uses min(k, evaluated files)."})
    result["by_case"] = {}
    for group in sorted({r["group"] for r in test}):
        rows = [r for r in test if r["group"] == group]
        result["by_case"][group] = compare(rows, model)["metrics"] if any(r["eligible"] for r in rows) else None
    destination.mkdir(parents=True)
    (destination / "benchmark.json").write_text(json.dumps(result, indent=2, allow_nan=False), encoding="utf-8")
    environment = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=select_autoescape(["html"]))
    (destination / "report.html").write_text(environment.get_template("benchmark.html").render(result=result), encoding="utf-8")
    write_manifest(destination)
    return result
