# Hardening and independent-image evaluation

The project now separates a working forensic engine from an experimental classifier and from evidence about the classifier's usefulness. There is no LLM integration. ML remains opt-in.

## What changed

- Replaced rule-derived classifier inputs with a versioned byte-feature schema. The model no longer consumes extension-mismatch, appended-data or keyword rule decisions.
- Required two independent training images and a separate validation image. Training does not open held-out test case files or labels; an automated test verifies this by removing those files before training.
- Added image-hash and file-content-hash overlap checks, unambiguous labels, independent scenario reasons, reference hashes and completed-analysis integrity checks.
- Selected the decision threshold using validation F1 only, with explicit tie rules; kept the test threshold frozen.
- Added a rules / ML / hybrid comparison with confusion matrices, precision, recall, F1, false-positive rates, top-k review metrics, per-file outcomes and provenance.
- Checked exported numeric JSON forest traversal against scikit-learn predictions. Legacy models are rejected; malformed indices, disconnected/shared nodes, cycles and nonfinite values are rejected.
- Bounded native metadata stdout and inventory count. Failed native reads consume the read budget. Source hashes are still checked on ordinary failure/interruption paths.
- Tracked activity parsing separately from byte extraction. Truncated, incomplete or failed artifact parsing is not counted as successful clean analysis during evaluation.
- Strengthened output verification against empty/incomplete manifests, missing or changed files, malformed hashes, path escapes and unexpected files.

## Reproducible experiment

Inputs are four separately created 64 MiB NTFS partition images under `demo/validation-v2/images`. Each has 32 scenario-labelled files, evenly split between benign content and content requiring review. Labels and known content hashes were written before analysis. The four images have distinct hashes and no identical labelled file content crossing splits.

| Split | Images | Labelled files | Use |
|---|---:|---:|---|
| Training | 2 | 64 | Fit forest weights |
| Validation | 1 | 32 | Select threshold from the fixed grid |
| Test | 1 | 32 | Score the frozen model and baselines |

Scenarios include disguised executable-signature specimens, appended PNG payloads, opaque planted exports, deleted exports and ordinary-format planted records. Benign controls include compressed backups, opaque authorized backups, intact images, correctly named executable-signature specimens, routine deletions and keyword-bearing security documentation. These are inert synthetic specimens, not a real malware collection.

The forest has 64 trees, maximum depth eight, minimum leaf size two, balanced class weights and seed 42. Seventeen features cover log size, byte entropy, header entropy, window entropy variation, zero/printable/diversity ratios, deletion metadata and content-type/extension categories. Features examine at most the first 64 KiB and never use rule flags or reference labels.

Threshold candidates were 0.3 through 0.9 in steps of 0.1. Validation selected **0.3**, giving 16 true positives, four false positives, no false negatives and 12 true negatives. Test results were not used to select a different threshold or modify the frozen fixture scenarios.

## Held-out test results

All 32 test labels had complete byte features. All four source images passed before/after SHA-256 verification.

| Approach | TP | FP | FN | TN | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Rules only | 12 | 8 | 4 | 8 | 60.0% | 75.0% | 0.667 | 50.0% |
| ML only | 16 | 6 | 0 | 10 | 72.7% | 100.0% | 0.842 | 37.5% |
| Rules OR ML | 16 | 12 | 0 | 4 | 57.1% | 100.0% | 0.727 | 75.0% |

| Review measure | Rules | ML | Hybrid |
|---|---:|---:|---:|
| Precision in first 5 files | 100% | 100% | 100% |
| Precision in first 10 files | 80% | 100% | 80% |
| Precision in first 20 files | 60% | 75% | 80% |
| Recall in first 10 files | 50% | 62.5% | 50% |

Rules flag any nonzero rule score. ML flags the frozen probability threshold. Hybrid is their union, with the existing additive ranking policy. It can add detections but cannot remove a false positive already raised by a rule. Rankings sort by descending score, then group/path for deterministic ties; top-k denominators are `min(k, evaluated files)`.

**Interpretation:** ML improves this controlled fixture's detection and top-10 review precision, but its false-positive rate is still substantial. Blindly merging every ML suggestion with every rule flag worsens false positives. These measurements justify an explicit experimental option and a comparison workflow, not automatic promotion of ML to the default detector.

The model's SHA-256 is `289a82db2b5258dde49a237ea0d1332a33375432d589bae1566726a608aa1d6a`. Exact manifest, labels and case hashes are recorded in `output/validation-v2/model.json`, `training.json` and `comparison/benchmark.json`. A readable report is `output/validation-v2/comparison/report.html`.

## Limits of this experiment

Separate images prevent the original within-image split problem, but all four images still come from related scenario families and the same generator. A model can learn synthetic formatting/size patterns instead of an investigation-relevant distinction. Successful classification of the planted ordinary-format records does not demonstrate understanding of theft or document meaning. Authorized and concealed opaque data can be indistinguishable from byte statistics alone. No result above estimates real-world forensic accuracy.

Additional independent corpora, authors, application versions, cases and realistic class imbalance are needed before claiming generalization. Reference labels must be independently established for the intended investigation question. Historical DFTT recovery hashes validate recovery, not suspiciousness labels, so they are not mixed into classifier accuracy results.

## Regression and security checks

The expanded suite passes **50 tests**, including all nine DFTT reference stream recoveries and the original custom NTFS evidence checks. It covers train/test isolation, split and content overlap, wrong reference hashes, missing features/coverage, legacy models, malformed numeric trees, failed-read budgeting, bounded metadata output, inventory truncation, invalid limits, manifest tampering and incomplete activity extraction.

The original simple demonstration still detects 10/10 expected rule pairs, recovers its deleted file with the known SHA-256, records both browser visits and leaves its source unchanged. Its six uncomplicated clean controls still produce no flags; the harder independent-image controls above show why that small original result was insufficient.

Reproduce the experiment using `scripts/create_validation_images.py` on Linux/WSL and `scripts/run_validation.py` for analysis/training/benchmarking. Use new output directories. Full commands and label schema are in the README. Old v1 models are retained as historical artifacts but cannot be loaded by the new inference path; re-analyze and retrain instead.
