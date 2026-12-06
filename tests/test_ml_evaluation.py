import json

import pytest

from disktriage.evaluate import evaluate
from disktriage.ml import FEATURES, load_model, predict
from disktriage.models import FileEntry
from disktriage.features import SCHEMA, extract_features


def test_json_model_prediction_and_cycle_rejection(tmp_path):
    model = {"format": "disktriage-rf-v3", "feature_schema": SCHEMA, "features": FEATURES, "threshold": .7,
             "trees": [{"feature": [1, -2, -2], "threshold": [7.8, -2, -2],
                        "left": [1, -1, -1], "right": [2, -1, -1], "probability": [.5, .1, .9]}]}
    path = tmp_path / "model.json"
    path.write_text(json.dumps(model))
    loaded = load_model(path)
    file = FileEntry("id", 0, "1", "/a.bin", 5000, entropy=7.99)
    file.ml_features = extract_features(file, bytes(range(256)) * 20)
    assert predict(loaded, file, []) == .9
    model["trees"][0]["left"][0] = 0
    path.write_text(json.dumps(model))
    with pytest.raises(ValueError, match="links"):
        load_model(path)


def test_unscanned_clean_files_are_not_true_negatives(tmp_path):
    case = {"files": [{"id": "a", "path": "/clean.txt", "content_status": "size_limit"}],
            "findings": [], "duration_seconds": 1, "integrity": {"verified": True}, "status": "completed_with_warnings"}
    truth = {"evidence": [{"path": "/missing.txt", "rules": ["deleted_file"]}], "clean": ["/clean.txt"]}
    (tmp_path / "case.json").write_text(json.dumps(case))
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    result = evaluate(tmp_path / "case.json", tmp_path / "truth.json")
    assert result["missed_rule_hits"] == 1
    assert result["fully_examined_clean_controls"] == 0
    assert result["false_positive_rate"] is None


def test_incomplete_activity_parse_is_not_a_true_negative(tmp_path):
    case = {"files": [{"id": "a", "path": "/History", "content_status": "complete", "artifact_status": "truncated"}],
            "findings": [], "duration_seconds": 1, "integrity": {"verified": True}, "status": "completed_with_warnings"}
    (tmp_path / "case.json").write_text(json.dumps(case))
    (tmp_path / "truth.json").write_text(json.dumps({"clean": ["/History"]}))
    result = evaluate(tmp_path / "case.json", tmp_path / "truth.json")
    assert result["fully_examined_clean_controls"] == 0
    assert result["false_positive_rate"] is None
