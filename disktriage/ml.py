"""Experimental content classifier with held-out image evaluation and JSON trees."""
import hashlib
import json
import math
from pathlib import Path

from .dataset import load_dataset
from .features import BASE_FEATURES, FEATURES, SCHEMA, vector


def features(entry, findings=None):
    """Rule outputs are deliberately ignored; inference uses stored byte features."""
    return vector(entry)


def classification_metrics(labels, predictions):
    if len(labels) != len(predictions) or any(y not in (0, 1) for y in labels) or any(p not in (0, 1) for p in predictions):
        raise ValueError("Metrics require equally sized binary labels and predictions")
    tp = sum(y == 1 and p == 1 for y, p in zip(labels, predictions))
    fp = sum(y == 0 and p == 1 for y, p in zip(labels, predictions))
    fn = sum(y == 1 and p == 0 for y, p in zip(labels, predictions))
    tn = sum(y == 0 and p == 0 for y, p in zip(labels, predictions))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "accuracy": (tp + tn) / len(labels) if labels else None}


def train(dataset_path, output, max_validation_fpr=None, feature_schema=SCHEMA):
    from sklearn import __version__ as sklearn_version
    from sklearn.ensemble import RandomForestClassifier
    destination = Path(output)
    if feature_schema not in ("content-v2", SCHEMA):
        raise ValueError("Unsupported training feature schema")
    feature_names = BASE_FEATURES if feature_schema == "content-v2" else FEATURES
    if max_validation_fpr is not None and (type(max_validation_fpr) not in (int, float) or not 0 <= max_validation_fpr <= 1):
        raise ValueError("Validation false-positive budget must be between zero and one")
    if destination.exists():
        raise ValueError("Model output already exists; choose a new filename")
    dataset = load_dataset(dataset_path, splits=("train", "validation"))
    training = [r for r in dataset["rows"] if r["split"] == "train"]
    validation = [r for r in dataset["rows"] if r["split"] == "validation"]
    if any(not r["eligible"] for r in training + validation):
        raise ValueError("Training/validation labels must all have complete byte features; resolve coverage gaps first")
    if len({r["group"] for r in training}) < 2 or not validation:
        raise ValueError("Training requires at least two independent training images and one validation image")
    for rows, name, minimum in ((training, "training", 4), (validation, "validation", 2)):
        if min(sum(r["label"] == y for r in rows) for y in (0, 1)) < minimum:
            raise ValueError(f"The {name} split needs at least {minimum} samples from each class")
    forest = RandomForestClassifier(n_estimators=64, max_depth=8, min_samples_leaf=2,
                                    class_weight="balanced", random_state=42, n_jobs=1)
    forest.fit([vector(r["file"], feature_schema) for r in training], [r["label"] for r in training])
    probabilities = forest.predict_proba([vector(r["file"], feature_schema) for r in validation])[:, 1]
    labels = [r["label"] for r in validation]
    candidates = []
    thresholds = (.3, .4, .5, .6, .7, .8, .9) if max_validation_fpr is None else tuple(i / 100 for i in range(5, 100, 5)) + (.99,)
    for threshold in thresholds:
        metrics = classification_metrics(labels, [int(p >= threshold) for p in probabilities])
        if max_validation_fpr is not None:
            if metrics["false_positive_rate"] > max_validation_fpr or metrics["recall"] == 0:
                continue
            key = (metrics["recall"], metrics["precision"], metrics["f1"], threshold)
        else:
            key = (metrics["f1"], -(metrics["false_positive_rate"] or 0), threshold)
        candidates.append((key, threshold, metrics))
    if not candidates:
        raise ValueError("No nonzero-recall threshold meets the validation false-positive budget; no model was saved")
    _, threshold, metrics = max(candidates, key=lambda item: item[0])
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        values = tree.value[:, 0, :]
        trees.append({"feature": tree.feature.tolist(), "threshold": tree.threshold.tolist(),
                      "left": tree.children_left.tolist(), "right": tree.children_right.tolist(),
                      "probability": (values[:, 1] / values.sum(axis=1)).tolist()})
    model = {"format": "disktriage-rf-v2" if feature_schema == "content-v2" else "disktriage-rf-v3", "feature_schema": feature_schema, "features": feature_names,
             "threshold": threshold, "trees": trees,
             "training": {"seed": 42, "sklearn_version": sklearn_version,
                          "train_samples": len(training), "validation_samples": len(validation),
                          "cases": dataset["cases"], "manifest_sha256": dataset["manifest_sha256"],
                          "development_content_sha256": sorted({r["file"]["sha256"] for r in training + validation}),
                          "development_families": sorted({r["family"] for r in training + validation if r.get("family")}),
                          "max_validation_fpr": max_validation_fpr,
                          "threshold_selection": ("Max validation recall under the declared false-positive budget; ties prefer precision, F1, then threshold. Test split never read."
                                                  if max_validation_fpr is not None else "Max validation F1; ties prefer lower FPR then higher threshold. Test split never read."),
                          "validation_metrics": metrics,
                          "limitation": "Experimental scenario-labelled content triage, not a malware detector or proof of wrongdoing."}}
    _validate_model(model)
    # Ensure exported JSON traversal matches the estimator, not just one prediction.
    for row, expected in zip(validation, probabilities):
        if not math.isclose(predict(model, row["file"]), float(expected), abs_tol=1e-12):
            raise ValueError("Exported model predictions do not match the trained forest")
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(model, stream, indent=2, allow_nan=False)
    return model["training"]


def load_model(path):
    with Path(path).open("rb") as stream:
        payload = stream.read(8 * 1024 * 1024 + 1)
    if len(payload) > 8 * 1024 * 1024:
        raise ValueError("Model exceeds 8 MiB")
    model = json.loads(payload)
    try:
        _validate_model(model)
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        raise ValueError("Invalid model structure or numeric values") from exc
    model["sha256"] = hashlib.sha256(payload).hexdigest()
    return model


def _validate_model(model):
    if model.get("format") == "disktriage-rf-v1":
        raise ValueError("Legacy rule-derived model rejected. Re-analyze images and train a content-v2 model using a dataset manifest.")
    expected = {"disktriage-rf-v2": ("content-v2", BASE_FEATURES), "disktriage-rf-v3": (SCHEMA, FEATURES)}
    schema, names = expected.get(model.get("format"), (None, None))
    if schema is None or model.get("feature_schema") != schema or model.get("features") != names:
        raise ValueError("Unsupported model format/features")
    if type(model["threshold"]) not in (int, float) or not 0 < model["threshold"] < 1:
        raise ValueError("Invalid model decision threshold")
    if not isinstance(model["trees"], list) or not 1 <= len(model["trees"]) <= 256:
        raise ValueError("Invalid model tree count")
    if "training" in model:
        training = model["training"]
        if not isinstance(training, dict) or not isinstance(training.get("cases"), list):
            raise ValueError("Invalid training provenance")
        hashes = training.get("development_content_sha256", [])
        if not isinstance(hashes, list) or any(not isinstance(h, str) or len(h) != 64 for h in hashes):
            raise ValueError("Invalid development content hashes")
        for case in training["cases"]:
            if not isinstance(case, dict) or case.get("split") not in {"train", "validation"} or len(case.get("image_sha256", "")) != 64:
                raise ValueError("Invalid training case provenance")
    for tree in model["trees"]:
        size = len(tree["feature"])
        if not 1 <= size <= 10000 or any(len(tree[k]) != size for k in ("threshold", "left", "right", "probability")):
            raise ValueError("Invalid tree dimensions")
        parents = [0] * size
        for i in range(size):
            threshold, probability = tree["threshold"][i], tree["probability"][i]
            if (type(threshold) not in (int, float) or not math.isfinite(threshold)
                    or type(probability) not in (int, float) or not 0 <= probability <= 1):
                raise ValueError("Invalid tree values")
            feature, left, right = tree["feature"][i], tree["left"][i], tree["right"][i]
            if any(type(v) is not int for v in (feature, left, right)):
                raise ValueError("Invalid tree indices")
            if left == right == -1:
                if feature != -2:
                    raise ValueError("Invalid leaf feature")
                continue
            if not 0 <= feature < len(names) or not i < left < size or not i < right < size or left == right:
                raise ValueError("Invalid tree links")
            parents[left] += 1
            parents[right] += 1
        if parents[0] or any(count != 1 for count in parents[1:]):
            raise ValueError("Invalid tree: nodes must form one rooted tree")


def predict(model, entry, findings=None):
    values = vector(entry, model["feature_schema"])
    probabilities = []
    for tree in model["trees"]:
        node = 0
        while tree["left"][node] != -1:
            node = tree["left"][node] if values[tree["feature"][node]] <= tree["threshold"][node] else tree["right"][node]
        probabilities.append(tree["probability"][node])
    return sum(probabilities) / len(probabilities)
