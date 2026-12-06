# DiskTriage

The repository includes the optional trained model at `models/expanded-v3.json`. It is not required for rules-only analysis; select it in the desktop app's Advanced settings when you want ML-assisted prioritization.

DiskTriage performs a read-only first pass over raw disk images. It inventories files, recovers deleted NTFS data streams where metadata permits, extracts Chrome/Firefox history and Windows shortcuts, and generates an explainable, prioritized HTML report with a UTC timeline.

The application provides a Python desktop app and command-line tool. Its browser-readable dashboard supports reviewing a completed case. It does not require a server, account, internet connection during analysis, administrator rights, or mounting the evidence.

## Desktop app (recommended for demonstrations)

Double-click **Launch DiskTriage.vbs** in this project folder. It prefers the updated v1.3 portable app, then the earlier build, then local Python. You can also launch `output/app-1.3/DiskTriage/DiskTriage.exe` directly. Keep the whole `DiskTriage` folder together; `_internal` contains Python, Tk, templates and the native analysis tools. The portable Windows app does not require Python or a separate Sleuth Kit installation on the target computer.

The monochrome interface includes light/dark modes, file and case selection, advanced scan limits, live stage/elapsed-time reporting, cancellation, result summaries, output verification, recent cases and a public demonstration library. It calls the same engine as the terminal tool. Heavy analysis runs in a separate process; the GUI thread does not read the image. Progress is stage-based rather than an invented percentage.

1. Choose **Demo images** or browse for a single raw image.
2. Choose where to save cases and enter a new case name.
3. Optionally adjust **Advanced settings**. Leave the model empty for rules-only analysis.
4. Click **Start analysis**. Use **Cancel safely** if needed; final integrity hashing can still take time.
5. Open the dashboard or the case folder after completion. Check warnings and coverage even when the source hashes match.

The app stores only preferences and recent case locations under `%LOCALAPPDATA%/DiskTriage/desktop.json` on Windows (XDG config storage on Linux). Reports and recovered files stay in the chosen case folder. When run outside this checkout, the portable app defaults to `Documents/DiskTriage/Cases`. Multiple windows share local preferences, but case outputs are never overwritten.

To launch from source after setup:

```powershell
.\.venv\Scripts\python.exe -m disktriage gui
```

To rebuild the portable app:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_app.ps1
```

The build excludes scikit-learn/scipy/numpy because the desktop app performs JSON-tree inference, not training. Training remains available through the project's Python CLI with the ML dependencies installed. Tkinter is included with standard Windows Python; Linux source installations may require `python3-tk`.

## Additional public demonstration images

Six downloaded raw images are available in `demo/public-library`. The desktop app loads this folder automatically in the project checkout; on another computer use **Demo images → Choose library folder** and select the copied library.

| Image family | Files | Useful demonstration |
|---|---:|---|
| DFTT #8 JPEG Search | 1 | Renamed image files, deleted JPEGs and alternate data streams |
| DFTT #10 NTFS Autodetect | 4 | Whole-disk versus partition images and explicit filesystem selection |
| DFTT #3 NTFS Keyword Search | 1 | NTFS inventory and file-signature triage; full-content keyword search is outside current scope |

These fixtures are authored by Brian Carrier and downloaded from a pinned commit in the official Sleuth Kit test-data repository. Archive SHA-256 values and image SHA-256 values are recorded in `catalog.json`; all six images also match the published reference MD5 values in the retained author documentation. MD5 is used only for comparison to historical references. Original GNU GPL license files, README files and HTML indexes are retained.

DFTT #10 intentionally contains **two valid filesystem views** per partition. Automatic detection correctly refuses the ambiguity. The library selects the **NTFS view explicitly** for those authored fixtures; the report records a warning that another view may exist. This is not full analysis of both filesystems. To choose the same view manually, use **Advanced settings → Evidence & model → Filesystem view**, or `--filesystem ntfs` on the CLI.

Each library entry shows what was actually checked and includes an **Open checked report** button. All six images passed source-integrity verification during validation; the four #10 variants require the explicit view. Embedded-image carving, archive/document extraction, full-content keyword search and decryption are not claimed.

To download a fresh copy rather than overwriting the existing library:

```powershell
.\.venv\Scripts\python.exe scripts\download_demo_images.py --out demo\public-library-new
```

The library occupies roughly 300 MiB uncompressed. Preserve source documentation and licenses when copying it for a demonstration. See `docs/DEMONSTRATION.md` for a suggested presentation sequence.

## Start on Windows

Python 3.10 or newer is required. From this project folder in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1
.\.venv\Scripts\python.exe -m disktriage doctor
.\.venv\Scripts\python.exe -m disktriage analyze .\demo\disk.img --out .\cases\my-first-case
Start-Process .\cases\my-first-case\report.html
```

Setup creates a local virtual environment, installs the Python dependencies and optional ML package, and downloads Sleuth Kit 4.15.0 from its official GitHub release into `.tools`. Each analysis needs a **new** output directory. On this development machine, `python -m disktriage` is also installed and usable directly.

To use a different Sleuth Kit installation:

```powershell
python -m disktriage analyze evidence.img --out cases\case-002 --tsk-bin C:\Tools\sleuthkit\bin
```

## Linux / WSL / macOS

Install Sleuth Kit first (`sudo apt install sleuthkit python3-venv` on Ubuntu, or `brew install sleuthkit` on macOS), then:

```sh
sh scripts/setup.sh
.venv/bin/python -m disktriage analyze evidence.img --out cases/case-001
```

Sleuth Kit is the supported backend; `pytsk3` is not required. `doctor` checks the four required native tools: `mmls`, `fsstat`, `fls`, and `icat`.

## What the tool does

1. SHA-256 hash the entire source image.
2. Discover allocated partitions or detect a standalone filesystem image. Offsets are sectors, not bytes.
3. Inventory filesystem metadata and NTFS data streams. Keep NTFS `$FILE_NAME` records distinct from actual file content.
4. Read eligible file bytes through `icat`, using its recovery mode for deleted files. Save deleted content as `.bin` in the case directory and hash those extracted bytes.
5. Apply signature/extension, appended JPEG/PNG data, image-size, entropy, keyword and alternate-data-stream checks.
6. Read browser visits from SQLite databases, including available WAL sidecars. Parse local/network LinkInfo and Unicode shortcut strings.
7. Rank files, merge file and activity events into a UTC timeline, and hash the source again.
8. Write the HTML/JSON/CSV results, audit log and SHA-256 output manifest.

Supported input is **one raw disk or partition image** with extension `.img`, `.dd`, `.raw`, `.ima`, `.bin`, or no extension. NTFS is the primary target. Basic ext4 analysis is also validated. Other filesystems exposed by Sleuth Kit are best effort. Container/split images such as E01, VHD/VHDX and VMDK must be exported to a single raw image first; do not just rename a container file.

## Options and limits

```powershell
python -m disktriage analyze evidence.img --out cases\case-003 --offset 2048 --sector-size 512 --max-file-mb 128 --max-total-mb 4096 --max-files 200000 --max-history 20000 --timeout 180 --entropy-threshold 7.8 --keywords "password,wipe,crack,secret"
```

| Option | Default | Meaning |
|---|---:|---|
| `--offset` | automatic | Filesystem start in sectors; omit to scan all readable allocated partitions |
| `--sector-size` | 512 | Device sector size in bytes; set 4096 for a known 4Kn image |
| `--max-file-mb` | 64 | Files above this size receive metadata checks only |
| `--max-total-mb` | 2048 | File-content read budget including failed native reads |
| `--max-files` | 100000 | Maximum regular file entries considered for content extraction |
| `--max-entries` | 250000 | Maximum inventory entries across all partitions |
| `--max-listing-mb` | 64 | Maximum stdout bytes per native metadata command before a visible failure |
| `--max-history` | 10000 | Earliest visits returned per browser database |
| `--timeout` | 120 | Seconds per native tool invocation; SQLite queries have a separate ten-second limit |
| `--entropy-threshold` | 7.8 | Bits per byte, using the first 1 MiB of fully extracted files |
| `--keywords` | built-in list | Comma-separated replacement; an empty string disables keyword checks |
| `--model` | off | Optional JSON Random Forest model |

Limits and failures are visible in each file's `content_status`, the case summary and warnings. Metadata command stdout has a separate 64 MiB default limit and inventory has a 250,000-entry limit. These are separate from content limits. Each bounded stream may read one extra byte to detect overflow; this is charged to the read budget. Very large images can require substantial time for the two full-image hashes. The HTML shows up to 10,000 regular file entries and events; JSON/CSV retains all collected results. Inventory JSON also contains directory and system metadata entries.

Exit codes: `0` completed (possibly with explicit warnings), `1` analysis failed or output verification failed, `2` input/dependency/command error, `3` source integrity failure, `130` interruption. Inspect the case status and coverage even when the command returns zero.

## Output files

| File | Contents |
|---|---|
| `report.html` | Offline dashboard with System/Light/Dark themes, priority charts, file filters, expandable findings, UTC activity, integrity and coverage |
| `case.json` | Complete result, configuration, versions, summary and warnings |
| `files.json` | Inventory, hashes, content status and recovery location |
| `findings.json` | Explainable rules and supporting values |
| `events.json`, `timeline.csv` | Collected UTC timeline |
| `audit.jsonl` | Run events, native commands, reads, hashes and failures |
| `recovered/*.bin` | Deleted bytes extracted by metadata address, with inert filenames |
| `manifest.json` | SHA-256 of all other case outputs |

```powershell
python -m disktriage verify cases\my-first-case
```

The manifest detects changes relative to itself; keep a trusted copy externally if tamper evidence is needed. It is not a digital signature. Recovered bytes matching the recorded length are still labelled `bytes_recovered_unverified`, because a deleted file's disk clusters may have been reused. A known reference hash is required to establish correct recovery.

## Reproduce the custom NTFS demonstration

The provided `demo/disk.img` is a 65 MiB MBR disk containing a 64 MiB NTFS volume. `demo/volume.img` is the same standalone volume. The creator plants inert PE signatures, mismatched extensions, appended image data, deterministic high-entropy content, filename keywords, a Unicode shortcut, Chrome history with a committed WAL-only visit, Firefox history, six clean controls, and a deleted file with a known hash.

To create a **new** copy on Ubuntu/WSL, install `ntfs-3g` and run the script as root. It formats and mounts only the blank image it creates inside a new output directory. Evidence analysis never uses this mount procedure.

```powershell
wsl -d Ubuntu-24.04 -u root -- apt-get install -y ntfs-3g
wsl -d Ubuntu-24.04 -u root -- python3 "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/scripts/create_demo.py" --out "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/demo-new"
python -m disktriage analyze demo-new\disk.img --out cases\demo-new
python -m disktriage evaluate cases\demo-new\case.json demo-new\truth.json --out cases\demo-new-evaluation.json
```

On Linux use `sudo python3 scripts/create_demo.py --out demo-new`. Change the Windows/WSL path to match your checkout. The builder requires FUSE support for `ntfs-3g`.

Ground truth uses `evidence: [{"path": "/exact/path", "rules": ["rule_id"], "sha256": "optional expected recovery hash", "deleted": true}]` and `clean: ["/clean/path"]`. An optional `partition` restricts matching by sector offset. Detection rate counts expected file/rule pairs; false-positive rate counts fully scanned clean controls that triggered any rule. Missing/unscanned controls are not counted as true negatives. Recovery rate counts matches against provided recovery hashes.

## Public benchmark

Brian Carrier's DFTT NTFS Undelete Test #1 is a small public image with eight deleted files and one deleted alternate stream. Fetch its pinned, hash-verified archive, retaining the included GPL license and reference documentation:

```powershell
python scripts\fetch_public_demo.py --out demo\public-new
python -m disktriage analyze demo\public-new\7-undel-ntfs\7-ntfs-undel.dd --out cases\public-new
```

The test suite checks all nine recovered streams against the author's published MD5 values. MD5 is used only to compare these historical benchmark references; DiskTriage's evidence and output integrity use SHA-256.

## Optional machine learning and independent evaluation

**Expanded study:** 394 newly labelled public-control/modified examples plus 128 earlier development examples. The validation-selected content-v3 model obtained 98.95% precision, 94% recall and 1.79% FPR on 156 fresh held-out labels. These are controlled concealment results, not real-world wrongdoing accuracy. The rules-OR-ML union still has a high false-positive rate. Full protocol, same-test baseline comparison and limitations: [docs/EXPANDED_TRAINING.md](docs/EXPANDED_TRAINING.md). Use `output/expanded-training/expanded-v3.json` in the updated app's optional model selector. No LLM is used.

The v2 classifier uses versioned byte features (bounded entropy samples, byte ratios, content type and claimed extension), plus deletion metadata. It does **not** consume rule decisions or keyword flags. Scores are uncalibrated review suggestions, not probabilities of wrongdoing. No LLM is used.

Training requires a dataset manifest with **at least two independent training images and a separate validation image**. The threshold is selected on validation data only. The benchmark scores a separate held-out test image, checking image hashes and file-content hashes for overlap. Reference labels must include an independently assigned scenario reason; they are not inferred from rule hits.

An evaluated synthetic example is in `demo/validation-v2`; its model and comparison report are in `output/validation-v2`. It has four real NTFS images and 128 labels, including benign archives, authorized opaque backups, routine deletions, security-policy filenames and ordinary-format planted evidence.

```powershell
# Train from already analyzed cases described by the dataset manifest:
.\.venv\Scripts\python.exe -m disktriage train demo\validation-v2\dataset.json --feature-schema content-v2 --out output\another-model.json
# Evaluate the frozen model on the manifest's test split:
.\.venv\Scripts\python.exe -m disktriage benchmark demo\validation-v2\dataset.json --model output\another-model.json --out output\another-comparison
# Explicitly opt into experimental ML during a new analysis:
.\.venv\Scripts\python.exe -m disktriage analyze evidence.img --out cases\with-ml --model output\another-model.json
```

A manifest uses `schema: "disktriage-dataset-v2"` and `cases: [{"group":"case-a", "split":"train", "case":"analysis/a/case.json", "labels":"labels/a.json"}, ...]`. Paths resolve relative to the manifest. Each labels file contains `labels: [{"path":"/file", "label":0, "reason":"Authorized backup", "sha256":"optional known reference"}, ...]`. Labels are zero for benign scenario content and one for content requiring review. Use `partition` and `deleted` when needed to identify one file. Missing or duplicate labels, failed integrity, ambiguous paths, cross-split duplicate content, reused images and missing content features are rejected. Training needs at least four files of each class in training and two of each class in validation.

To reproduce the complete fixture experiment, create a NEW dataset on Linux/WSL, then run the Windows analysis driver:

```powershell
wsl -d Ubuntu-24.04 -u root -- python3 "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/scripts/create_validation_images.py" --out "/mnt/c/Users/ahmed/OneDrive/Desktop/IS Project/demo/validation-new"
.\.venv\Scripts\python.exe scripts\run_validation.py demo\validation-new\dataset.json --out output\validation-new
```

The creator requires `ntfs-3g` and FUSE, formats only new blank images, and assigns labels before analysis. On Linux use `sudo python3 scripts/create_validation_images.py --out demo/validation-new` followed by `.venv/bin/python scripts/run_validation.py ...`. The driver writes analyses, a trained JSON model, the frozen test comparison and a readable comparison report. Existing output directories are refused.

**Measured tradeoff:** on the 32-label synthetic held-out image, rules detected 12/16 planted items with eight false positives; ML detected 16/16 with six false positives. Their union detected 16/16 but raised 12 false positives. This does not establish real-world performance, and ML remains disabled by default. See `docs/VALIDATION_V2.md` for all metrics, shortcomings and provenance.

Legacy `disktriage-rf-v1` models are rejected with a retraining message. Version 1.3 supports v2 and v3 JSON models. New analyses store content-v3 revision 1 features; old v2 models read the compatible 17-feature prefix. Training defaults to content-v3 and requires re-analysis of older cases. Use `--feature-schema content-v2` to fit older v2 cases. `--max-validation-fpr 0.05` selects an empirical validation false-positive budget instead of the default max-F1 policy. Optional label `family` identifiers prevent source/derivative leakage across splits. The previous single-case `train CASE LABELS` workflow has been replaced by `train DATASET`. JSON tree inference still requires no scikit-learn installation; training does.

## Tests and documentation

```powershell
python -m pytest -q
```

Real-image tests run when the corresponding local demo files and Sleuth Kit are present; otherwise they explicitly skip. The custom demo, public benchmark and ext4 fixture were all exercised during development. See `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/EVALUATION.md`, `docs/VALIDATION_V2.md` and `THIRD_PARTY.md` for design, limitations, measured results and source attribution.
