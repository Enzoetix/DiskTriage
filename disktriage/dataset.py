"""Load labelled cases with explicit image-level splits and provenance checks."""
import json
from collections import defaultdict
from pathlib import Path
import re

from .features import vector
from .models import sha256_file


def read_json(path):
    result = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"Expected a JSON object: {path}")
    return result


def load_dataset(path, splits=("train", "validation", "test")):
    try:
        return _load_dataset(path, splits)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"Malformed dataset, case, or label structure: {exc}") from exc


def _load_dataset(path, splits):
    path = Path(path).resolve(strict=True)
    manifest = read_json(path)
    descriptions = manifest.get("cases", [])
    if manifest.get("schema") != "disktriage-dataset-v2" or not descriptions:
        raise ValueError("Use a disktriage-dataset-v2 manifest with separate image cases")
    groups, declared_cases, seen_images, seen_content, rows, cases = set(), set(), {}, {}, [], []
    seen_families = {}
    for description in descriptions:
        split, group = description["split"], description["group"]
        if split not in {"train", "validation", "test"} or not isinstance(group, str) or not group.strip():
            raise ValueError("Each case requires a train/validation/test split and a nonempty group")
        if group in groups:
            raise ValueError("Each independent case must have a unique group")
        groups.add(group)
        case_path = (path.parent / description["case"]).resolve()
        if case_path in declared_cases:
            raise ValueError("The same case cannot appear in more than one dataset entry")
        declared_cases.add(case_path)
        # Training never opens held-out test case data or test labels.
        if split not in splits:
            continue
        case = read_json(case_path)
        digest = case["integrity"].get("before")
        if (case["status"] not in {"completed", "completed_with_warnings"}
                or not case["integrity"].get("verified") or digest != case["integrity"].get("after")
                or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            raise ValueError(f"Case {group} lacks a completed, integrity-verified analysis")
        if digest in seen_images:
            raise ValueError(f"Image reused by {group} and {seen_images[digest]}; splits must use independent images")
        seen_images[digest] = group
        labels_path = (path.parent / description["labels"]).resolve(strict=True)
        labels = read_json(labels_path).get("labels", [])
        if not labels:
            raise ValueError(f"Case {group} has no labels")
        labelled_ids = set()
        files_by_path, findings_by_file = defaultdict(list), defaultdict(list)
        for file in case["files"]:
            files_by_path[file["path"]].append(file)
        for finding in case["findings"]:
            if finding["rule"] != "ml_classifier":
                findings_by_file[finding["file_id"]].append(finding)
        for label in labels:
            if type(label.get("label")) is not int or label["label"] not in (0, 1):
                raise ValueError("Labels must be integers 0 or 1")
            if not isinstance(label.get("reason"), str) or not label["reason"].strip():
                raise ValueError("Every label requires an independently assigned scenario reason")
            matches = [f for f in files_by_path[label["path"]] if f["content_status"] != "metadata_only"
                       and ("partition" not in label or label["partition"] == f["partition"])
                       and ("deleted" not in label or label["deleted"] == f["deleted"])]
            if len(matches) != 1 or matches[0]["id"] in labelled_ids:
                raise ValueError(f"Label must identify one unique file: {group}: {label['path']}")
            file = matches[0]
            family = label.get("family")
            if family is not None:
                if not isinstance(family, str) or not family.strip() or len(family) > 256:
                    raise ValueError("Source families must be nonempty strings of at most 256 characters")
                if family in seen_families and seen_families[family] != split:
                    raise ValueError("Source/derivative family crosses dataset splits")
                seen_families[family] = split
            labelled_ids.add(file["id"])
            eligible = file["content_status"] == "complete"
            if eligible:
                vector(file, file.get("ml_features", {}).get("schema"))
                content_hash = file.get("sha256")
                if not isinstance(content_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", content_hash):
                    raise ValueError("Complete labelled files require SHA-256 provenance")
                if "sha256" in label and label["sha256"] != content_hash:
                    raise ValueError(f"Label/reference content mismatch: {group}: {label['path']}")
                previous = seen_content.get(content_hash)
                if previous and previous != split:
                    raise ValueError("Duplicate file content crosses dataset splits")
                seen_content[content_hash] = split
            rows.append({"group": group, "split": split, "image_sha256": digest, "file": file,
                         "label": label["label"], "reason": label["reason"], "eligible": eligible, "family": family,
                         "findings": findings_by_file[file["id"]]})
        cases.append({"group": group, "split": split, "image_sha256": digest,
                      "case_sha256": sha256_file(case_path), "labels_sha256": sha256_file(labels_path),
                      "duration_seconds": case["duration_seconds"], "labelled_files": len(labels)})
    return {"rows": rows, "cases": cases, "manifest_sha256": sha256_file(path),
            "description": manifest.get("description", "User-labelled dataset")}
