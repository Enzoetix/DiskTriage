from pathlib import Path
import json


def evaluate(case_path, truth_path):
    """Ground truth names expected file/rule pairs and explicitly clean controls."""
    case = json.loads(Path(case_path).read_text(encoding="utf-8"))
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    files = case["files"]
    rules = {}
    for finding in case["findings"]:
        rules.setdefault(finding["file_id"], set()).add(finding["rule"])

    def matches(spec):
        return [f for f in files if f["path"] == spec["path"]
                and ("partition" not in spec or f["partition"] == spec["partition"])
                and ("deleted" not in spec or f["deleted"] == spec["deleted"])]

    outcomes = []
    found = expected = recovered = recovery_targets = 0
    for spec in truth.get("evidence", []):
        candidates = matches(spec)
        for rule in spec["rules"]:
            hit = any(rule in rules.get(f["id"], set()) for f in candidates)
            outcomes.append({"path": spec["path"], "rule": rule, "detected": hit})
            expected += 1
            found += hit
        if "sha256" in spec:
            recovery_targets += 1
            correct = any(f["recovered_path"] and f["sha256"] == spec["sha256"] for f in candidates)
            recovered += correct
            outcomes.append({"path": spec["path"], "recovery_hash_matches": correct})
    false_positive = examined_clean = 0
    clean_outcomes = []
    for spec in truth.get("clean", []):
        if isinstance(spec, str):
            spec = {"path": spec}
        candidates = matches(spec)
        complete = bool(candidates) and all(f["content_status"] == "complete"
                   and f.get("artifact_status") in (None, "complete") for f in candidates)
        # Missing or unscanned controls cannot be claimed as true negatives.
        triggered = sorted(set().union(*(rules.get(f["id"], set()) for f in candidates)))
        if complete:
            examined_clean += 1
            false_positive += bool(triggered)
        clean_outcomes.append({"path": spec["path"], "fully_examined": complete, "rules": triggered})
    return {"expected_rule_hits": expected, "detected_rule_hits": found, "missed_rule_hits": expected - found,
            "detection_rate": found / expected if expected else None,
            "clean_controls": len(clean_outcomes), "fully_examined_clean_controls": examined_clean,
            "false_positive_files": false_positive,
            "false_positive_rate": false_positive / examined_clean if examined_clean else None,
            "recovery_targets": recovery_targets, "hash_verified_recoveries": recovered,
            "recovery_rate": recovered / recovery_targets if recovery_targets else None,
            "processing_seconds": case["duration_seconds"], "source_integrity_verified": case["integrity"]["verified"],
            "case_status": case["status"], "evidence": outcomes, "clean": clean_outcomes}
