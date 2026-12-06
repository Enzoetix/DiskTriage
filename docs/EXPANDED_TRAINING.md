# Expanded public-data training study

The selected content-v3 Random Forest detected 94 of 100 staged positive files and flagged 1 of 56 negative controls on a fresh held-out NTFS image: **98.95% precision, 94% recall, 1.79% false-positive rate, 95.51% accuracy**. This is controlled concealment triage, not a measured real-world malware, theft, or criminal-intent detector. No LLM is involved.

## Data and labels

394 new labelled examples were placed in three new NTFS images. The earlier 128 synthetic examples are now development/training data, including the previously inspected test image. They are never reported as fresh test data for this study.

| Split | Negative | Positive | Total |
|---|---:|---:|---:|
| Training, including earlier development cases | 130 | 155 | 285 |
| Validation | 32 | 49 | 81 |
| Fresh test | 56 | 100 | 156 |
| Total | 218 | 304 | 522 |

Downloaded controls include Digital Corpora NPS2009 NTFS1 documents and Canon camera-card JPEGs, libpng PNGsuite files, libjpeg-turbo reference JPEGs, official Python runtime files, Microsoft Coreinfo, and SQLite tools. Controls mean unmodified format/storage-test files with no concealment introduced; this does not certify universal benignness. Ciphertext from NTFS1's Encrypted directory was excluded. General Govdocs files were not used as blanket clean ground truth.

Positive examples deliberately rename known formats to misleading extensions or append a known export payload to valid images. Labels are assigned from these transformations before analysis, not copied from detector outputs. Each split also contains eight authorized opaque backups and eight concealed opaque exports: byte statistics alone cannot reliably distinguish their different contextual purposes.

All originals and modified copies stay within a source family and one split. Canon's camera sequence is reserved entirely for test; Python is training, Coreinfo validation, and SQLite test. PNG images with identical decoded RGB pixels share a family. Exact content hashes, image hashes, and declared family identifiers are checked for overlap. This reduces leakage; it does not establish independence from every possible upstream visual or semantic relationship. Several examples share a source, so file counts overstate the number of independent populations.

## Selection protocol and fair comparison

`demo/expanded-training/plan.json` was frozen before fitting. Both expanded candidates use the same forest parameters: 64 trees, depth 8, minimum leaf size 2, balanced class weights, seed 42. A threshold grid maximizes validation recall subject to validation FPR <=5%; ties prefer precision, F1, then a higher threshold. A model with no feasible nonzero-recall operating point is not saved.

The candidate was selected using validation recall, precision and F1, preferring fewer features on an exact tie. `output/expanded-training/selection-before-test.json` records this choice before held-out predictions. The winning v3 threshold is 0.60; validation had 41 TP, 1 FP, 8 FN and 31 TN. Its observed validation FPR is 3.13%. The 5% constraint is an empirical selection budget, not a population guarantee.

All three models were then scored on the **same fresh 156-label test image**, with full labelled-file coverage:

| ML model | TP | FP | FN | TN | Precision | Recall | FPR | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Frozen original v2, threshold .30 | 97 | 48 | 3 | 8 | 66.90% | 97% | 85.71% | 67.31% |
| Expanded data, original 17 features, threshold .85 | 13 | 1 | 87 | 55 | 92.86% | 13% | 1.79% | 43.59% |
| Selected expanded v3, 20 features, threshold .60 | 94 | 1 | 6 | 55 | 98.95% | 94% | 1.79% | 95.51% |

The gain combines more representative controls, stricter validation-based threshold selection, and better features. It must not be attributed to more data alone. The v3 additions are tail entropy, tail printable fraction, and log trailing-image byte count. The first two inspect at most the last 64 KiB; image structure is parsed within the already bounded extracted file. The structure parser is also used by an existing rule: this is an engineered feature, not evidence that the forest independently discovered concealment. Rule results and labels are not inference inputs. The first 17 features remain compatible with v2 models.

All seven v3 test mistakes occurred in the context-only opaque challenge: 2/8 concealed exports detected and 1/8 authorized backups flagged. The remaining 140 examples (48 unmodified public controls, 92 staged modifications) were classified correctly. That easy, transformation-defined subset does not justify a universal 100% claim. With just 56 negative controls, the approximate 95% Wilson interval for the observed 1/56 FPR is 0.32%–9.45%, before accounting for source dependence.

## Rules and the app

The rules and rules-OR-ML union each produce 100 TP, 44 FP, 0 FN and 12 TN on this test: 69.44% precision and 78.57% FPR. Many broad rules intentionally surface compressed/high-entropy controls. **The improved ML metrics do not describe the app's combined flagged-file count.** Keep rules as explainable leads and inspect the `ml_classifier` finding separately. The model remains opt-in. Neither score is a probability of wrongdoing.

Open the updated portable app through `Launch DiskTriage.vbs`. In Advanced settings, select `output/expanded-training/expanded-v3.json` as the optional model. The v1.3 portable distribution includes a copy under `models/expanded-v3.json`. Version 1.2 cannot load v3 models.

Readable test comparison: `output/expanded-training/expanded-v3/report.html`. All per-file predictions and reasons are in its `benchmark.json`. Original model bytes, both expanded candidates, frozen selection, source locks and all comparisons are retained. Source evidence hashes matched before and after analysis. SHA-256 manifests detect later output changes but do not independently establish trust or chain of custody.

## Reproduction

Use a new study folder and output directory. Source downloads are pinned by SHA-256 and exact size in `scripts/data/expanded-training-sources.json`; author documents and licenses are retained in the source folder. Historical reference MD5/SHA-1 verifies EWF exports in addition to recorded SHA-256. Exporting E01 and making new NTFS fixtures requires WSL/Linux with ewf-tools, ntfs-3g and FUSE. Analysis itself mounts no evidence.

```powershell
.\.venv\Scripts\python.exe scripts\prepare_expanded_training.py --out demo\expanded-reproduction
wsl -d Ubuntu-24.04 -u root -- python3 "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/scripts/create_expanded_images.py" "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/demo/expanded-reproduction"
.\.venv\Scripts\python.exe scripts\run_expanded_study.py --root demo\expanded-reproduction --out output\expanded-reproduction
```

The preparation script depends on the earlier synthetic images retained in `demo/validation-v2`. NTFS metadata can vary across fixture creation; labels, transformations and source bytes are reproducible. Do not execute downloaded control binaries. New investigations and new source families are still needed for stronger external validation; this inspected test must not be reused as an unseen test for later tuning.
