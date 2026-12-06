from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import random

import pytest

from disktriage.benchmark import benchmark, compare
from disktriage.dataset import load_dataset
from disktriage.features import FEATURES, SCHEMA, extract_features, vector
from disktriage.ml import classification_metrics, features, load_model, predict, train
from disktriage.models import FileEntry


def put(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def dataset(tmp_path):
    manifest = {"schema": "disktriage-dataset-v2", "cases": []}
    for group, split in (("a", "train"), ("b", "train"), ("v", "validation"), ("t", "test")):
        files, labels, findings = [], [], []
        for i in range(8):
            label = i % 2
            data = random.Random(group + str(i)).randbytes(5000 + i) if label else (f"ordinary text {group}-{i}\n" * 30).encode()
            entry = FileEntry(f"{group}:{i}", 0, str(i + 30), f"/file-{i}.dat", len(data), mode="r/r", content_status="complete")
            entry.sha256 = hashlib.sha256(data).hexdigest()
            entry.ml_features = extract_features(entry, data)
            files.append(asdict(entry))
            labels.append({"path": entry.path, "label": label, "reason": "Preassigned test scenario", "sha256": entry.sha256})
            if label:
                findings.append({"file_id": entry.id, "rule": "high_entropy", "score": 35})
        digest = hashlib.sha256(group.encode()).hexdigest()
        put(tmp_path / f"{group}.json", {"status": "completed", "integrity": {"verified": True, "before": digest, "after": digest},
                                        "files": files, "findings": findings, "duration_seconds": .1})
        put(tmp_path / f"{group}-labels.json", {"labels": labels})
        manifest["cases"].append({"group": group, "split": split, "case": f"{group}.json", "labels": f"{group}-labels.json"})
    put(tmp_path / "dataset.json", manifest)
    return tmp_path / "dataset.json"


def test_features_do_not_depend_on_rule_results():
    entry = FileEntry("id", 0, "30", "/data.bin", 512)
    entry.ml_features = extract_features(entry, bytes(range(256)) * 2)
    assert features(entry, []) == features(entry, [{"file_id": "id", "rule": "extension_mismatch", "score": 100}])
    assert not {"extension_mismatch", "appended_image_data", "keyword"} & set(FEATURES)
    entry.ml_features["values"][0] = float("nan")
    with pytest.raises(ValueError, match="finite"):
        vector(entry)


def test_training_never_opens_test_labels(dataset, tmp_path):
    (tmp_path / "t-labels.json").unlink()
    (tmp_path / "t.json").unlink()
    result = train(dataset, tmp_path / "model.json")
    assert result["train_samples"] == 16
    assert result["validation_samples"] == 8
    assert {c["split"] for c in result["cases"]} == {"train", "validation"}


def test_heldout_benchmark_and_frozen_threshold(dataset, tmp_path):
    train(dataset, tmp_path / "model.json")
    model = load_model(tmp_path / "model.json")
    threshold = model["threshold"]
    result = benchmark(dataset, tmp_path / "model.json", tmp_path / "benchmark")
    assert result["evaluated_files"] == 8
    assert result["coverage"] == 1
    assert result["model_threshold"] == threshold
    assert set(result["metrics"]) == {"rules", "ml", "hybrid"}
    assert all(sum(m[k] for k in ("tp", "fp", "fn", "tn")) == 8 for m in result["metrics"].values())
    from disktriage.integrity import verify_outputs
    assert verify_outputs(tmp_path / "benchmark")["verified"]


@pytest.mark.parametrize("problem", ["image", "content", "case", "group", "label", "coverage", "features"])
def test_dataset_rejects_invalid_provenance(dataset, tmp_path, problem):
    manifest = json.loads(dataset.read_text())
    case = json.loads((tmp_path / "v.json").read_text())
    labels = json.loads((tmp_path / "v-labels.json").read_text())
    if problem == "image":
        case["integrity"] = json.loads((tmp_path / "a.json").read_text())["integrity"]
    elif problem == "content":
        digest = json.loads((tmp_path / "a.json").read_text())["files"][0]["sha256"]
        case["files"][0]["sha256"] = labels["labels"][0]["sha256"] = digest
    elif problem == "case":
        manifest["cases"][2]["case"] = "a.json"
    elif problem == "group":
        manifest["cases"][2]["group"] = "a"
    elif problem == "label":
        labels["labels"][0]["sha256"] = "0" * 64
    elif problem == "coverage":
        case["files"][0]["content_status"] = "read_error"
    else:
        case["files"][0]["ml_features"] = None
    put(dataset, manifest)
    put(tmp_path / "v.json", case)
    put(tmp_path / "v-labels.json", labels)
    with pytest.raises(ValueError):
        train(dataset, tmp_path / "bad-model.json")
    assert not (tmp_path / "bad-model.json").exists()


def test_missing_reason_and_duplicate_labels_are_rejected(dataset, tmp_path):
    path = tmp_path / "a-labels.json"
    labels = json.loads(path.read_text())
    labels["labels"][0]["reason"] = ""
    put(path, labels)
    with pytest.raises(ValueError, match="reason"):
        load_dataset(dataset)
    labels["labels"][0]["reason"] = "Independent assignment"
    labels["labels"].append(deepcopy(labels["labels"][0]))
    put(path, labels)
    with pytest.raises(ValueError, match="unique"):
        load_dataset(dataset)


def test_incomplete_test_labels_are_excluded_not_true_negatives(dataset, tmp_path):
    train(dataset, tmp_path / "model.json")
    path = tmp_path / "t.json"
    case = json.loads(path.read_text())
    case["files"][0]["content_status"] = "size_limit"
    put(path, case)
    result = benchmark(dataset, tmp_path / "model.json", tmp_path / "benchmark")
    assert result["evaluated_files"] == 7
    assert result["coverage"] == 7 / 8
    assert len(result["excluded"]) == 1


def test_legacy_and_malformed_models_rejected(tmp_path):
    path = tmp_path / "model.json"
    put(path, {"format": "disktriage-rf-v1"})
    with pytest.raises(ValueError, match="Legacy"):
        load_model(path)
    base = {"format": "disktriage-rf-v3", "feature_schema": SCHEMA, "features": FEATURES, "threshold": .7,
            "trees": [{"feature": [1, -2, -2], "threshold": [7.8, -2, -2], "left": [1, -1, -1],
                       "right": [2, -1, -1], "probability": [.5, .1, .9]}]}
    for field, value in (("threshold", float("nan")), ("probability", 1.5), ("left", 0), ("right", 1)):
        model = deepcopy(base)
        model["trees"][0][field][0] = value
        put(path, model)
        with pytest.raises(ValueError):
            load_model(path)


def test_metrics_known_confusion_matrix():
    result = classification_metrics([1, 1, 0, 0], [1, 0, 1, 0])
    assert (result["tp"], result["fp"], result["fn"], result["tn"]) == (1, 1, 1, 1)
    assert result["precision"] == result["recall"] == result["f1"] == .5


def test_benchmark_rejects_model_training_image_disguised_as_test(dataset, tmp_path):
    train(dataset, tmp_path / "model.json")
    manifest = json.loads(dataset.read_text())
    manifest["cases"] = [dict(manifest["cases"][0], split="test", group="renamed-test")]
    put(dataset, manifest)
    with pytest.raises(ValueError, match="overlaps"):
        benchmark(dataset, tmp_path / "model.json", tmp_path / "invalid-benchmark")


def test_malformed_dataset_produces_actionable_error(tmp_path):
    path = tmp_path / "dataset.json"
    put(path, {"schema": "disktriage-dataset-v2", "cases": [123]})
    with pytest.raises(ValueError, match="Malformed"):
        load_dataset(path)


def test_negative_only_case_does_not_invent_recall(dataset, tmp_path):
    train(dataset, tmp_path / "model.json")
    rows = [r for r in load_dataset(dataset)["rows"] if r["split"] == "test" and r["label"] == 0]
    result = compare(rows, load_model(tmp_path / "model.json"))
    assert result["metrics"]["ml"]["recall_at_5"] is None


def test_validation_budget_and_infeasible_operating_point(dataset, tmp_path):
    result = train(dataset, tmp_path / "budget.json", max_validation_fpr=0)
    assert result["validation_metrics"]["false_positive_rate"] == 0
    assert result["validation_metrics"]["recall"] > 0
    # Opposite labels with identical features cannot be separated by a threshold.
    path = tmp_path / "v.json"
    case = json.loads(path.read_text())
    for file in case["files"]:
        file["ml_features"] = deepcopy(case["files"][0]["ml_features"])
    put(path, case)
    with pytest.raises(ValueError, match="No nonzero-recall"):
        train(dataset, tmp_path / "impossible.json", max_validation_fpr=0)
    assert not (tmp_path / "impossible.json").exists()


def test_source_family_leakage_is_rejected_without_duplicate_bytes(dataset, tmp_path):
    for group in ("a", "v"):
        path = tmp_path / f"{group}-labels.json"
        labels = json.loads(path.read_text())
        labels["labels"][0]["family"] = "same-photo-and-its-derivatives"
        put(path, labels)
    with pytest.raises(ValueError, match="family crosses"):
        train(dataset, tmp_path / "leaked.json")


def test_benchmark_checks_family_provenance_even_in_test_only_manifest(dataset, tmp_path):
    path = tmp_path / "a-labels.json"
    labels = json.loads(path.read_text())
    labels["labels"][0]["family"] = "shared-distribution"
    put(path, labels)
    train(dataset, tmp_path / "model.json")
    path = tmp_path / "t-labels.json"
    labels = json.loads(path.read_text())
    labels["labels"][0]["family"] = "shared-distribution"
    put(path, labels)
    manifest = json.loads(dataset.read_text())
    manifest["cases"] = [manifest["cases"][-1]]
    put(dataset, manifest)
    with pytest.raises(ValueError, match="families overlap"):
        benchmark(dataset, tmp_path / "model.json", tmp_path / "leaked")


def test_v2_model_accepts_original_features_and_v3_prefix(dataset, tmp_path):
    from disktriage.features import BASE_FEATURES
    train(dataset, tmp_path / "old-schema.json", feature_schema="content-v2")
    model = load_model(tmp_path / "old-schema.json")
    file = load_dataset(dataset)["rows"][0]["file"]
    expected = predict(model, file)
    old = deepcopy(file)
    old["ml_features"] = {"schema": "content-v2", "values": file["ml_features"]["values"][:len(BASE_FEATURES)]}
    assert predict(model, old) == expected
    with pytest.raises(ValueError, match="lacks content-v3"):
        vector(old)


def test_tail_and_structure_features_examine_large_image_end():
    from io import BytesIO
    from PIL import Image
    image = Image.frombytes("RGB", (256, 256), random.Random(42).randbytes(256 * 256 * 3))
    stream = BytesIO()
    image.save(stream, format="PNG")
    data = stream.getvalue()
    assert len(data) > 65536
    entry = FileEntry("id", 0, "30", "/photo.png", len(data), detected_type="png")
    original = extract_features(entry, data)
    modified = extract_features(entry, data + b"known appended export" * 300)
    assert original["values"][19] == 0
    assert modified["values"][19] > 0
    assert original["values"][1:17] == modified["values"][1:17]
    entry.ml_features = modified
    assert len(vector(entry)) == 20
    entry.ml_features["revision"] = 0
    with pytest.raises(ValueError, match="revision"):
        vector(entry)
