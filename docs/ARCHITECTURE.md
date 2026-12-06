# Architecture

## Data flow

```text
Raw image -> SHA-256 before -> partition discovery -> filesystem inventory
                                                       |
                       bounded read-only icat extraction
                                                       |
                   metadata rules + content rules + artifact parsers
                                                       |
                       optional JSON Random Forest -> scores + UTC events
                                                       |
Raw image -> SHA-256 after -> integrity comparison -> HTML + JSON + CSV
                                                       |
                                          audit log + output hash manifest
```

## Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Commands, argument validation and exit codes |
| `backend.py` | Native tool discovery, partition probing, bodyfile parsing and bounded extraction |
| `models.py` | File/partition/finding/event records, hashing and UTC conversion |
| `engine.py` | Case lifecycle, file processing, activity aggregation, integrity and exports |
| `rules.py` | Magic signatures, entropy, image structure and explainable heuristics |
| `artifacts.py` | Chrome/Firefox SQLite queries and bounded Shell Link parsing |
| `report.py`, `templates/report.html` | Escaped offline HTML presentation |
| `evaluate.py` | Ground-truth comparisons and coverage-aware metrics |
| `features.py` | Versioned byte statistics and file type/extension features, without rule results |
| `dataset.py` | Explicit image splits, label validation and leakage checks |
| `ml.py` | Optional multi-image training, validation threshold selection and safe JSON-tree inference |
| `benchmark.py` | Frozen rules/ML/hybrid comparison on held-out image labels |
| `integrity.py` | Output manifest creation and strict verification |

## Native backend

Sleuth Kit is invoked with explicit argument arrays and `-i raw`; commands never pass through a shell. `mmls -a` supplies allocated partition offsets. `fsstat` verifies each readable filesystem. If no partition table is recognized, sector zero is probed as a standalone volume. `--offset` bypasses discovery for a known filesystem position. `-b` and `-o` consistently use the selected sector size and sector offset.

`fls -r -m /` emits bodyfile records with UTC-compatible Unix timestamps. Parsing starts from the fixed fields at the right so a pipe in a filename does not shift metadata columns. File IDs combine partition sector, metadata address and inventory sequence; paths are descriptive evidence, never extraction destinations. NTFS records identify attributes with `MFT-type-id`. Only `$DATA` attributes (type 128) are scanned; `$FILE_NAME` attributes and directory indexes remain metadata. Named data streams keep their full metadata address.

Deleted names can have `-/r...` mode in the bodyfile; metadata type after the slash determines whether content belongs to a regular file. Entries marked reallocated are inventoried and flagged but their content is not attributed to the former file. Reserved NTFS system records are not content-scanned. Orphan user records remain eligible, though their original parent path may be lost.

`icat -r` performs metadata-based recovery for deleted entries. A process timer and per-file byte cap bound extraction. Native stderr goes to a temporary file to avoid pipe deadlocks. Failed or oversized extractions are removed. Source names cannot select output paths; all recovered names use numeric partition/inode identifiers and `.bin`.

## Artifact extraction

All parsing operates on temporary extracted bytes. Browser database copies retain unique same-directory, same-partition allocated WAL/SHM companions. Deleted databases are not paired with sidecars of uncertain generation. SQLite opens a disposable copy in `mode=ro` with `query_only=ON`, `trusted_schema=OFF`, a progress deadline and an explicit row cap. A generated SHM file, if SQLite needs one, is in temporary workspace only.

Chrome visit microseconds are relative to 1601-01-01 UTC; Firefox uses Unix microseconds. Queries join visits with their URL/title records and keep separate visits. Shortcut parsing supports header target timestamps, local/network LinkInfo, ANSI/Unicode strings and relative target paths. IDList and ExtraData target resolution are not implemented. Shortcut header times describe target metadata, not the shortcut's last use.

## Scoring

| Rule | Weight |
|---|---:|
| `extension_mismatch` | 80 |
| `appended_image_data` | 65 |
| `high_entropy` | 35; 10 for a recognized compressed format |
| `activity_keyword` | 35 |
| `ml_classifier` | 30 |
| `oversized_image` | 25 |
| `alternate_stream` | 25 |
| `filename_keyword` | 20 |
| `deleted_file` | 20 |

Per-file priority sums the highest weight of each distinct triggered rule and caps the result at 100. Repeated visits do not repeatedly add the same keyword weight. Scores are priorities, not calibrated probabilities. The optional model's uncalibrated output is reported separately with the SHA-256 of the exact model bytes loaded. Models developed on the current image generate an explicit in-sample warning.

Entropy is Shannon entropy over the first 1 MiB of a completely extracted file, requiring at least 4096 sample bytes. JPEG parsing skips length-delimited metadata and escaped compressed bytes before locating EOI; PNG parsing walks chunks to IEND. Appended data is a concealment indicator, not a general steganography detector. Extension identification recognizes PE, PDF, common image/archive formats, SQLite, ELF and OLE; ZIP-based Office packages are identified from their entry names without decompressing documents.

## Case lifecycle

A case output directory must not exist before the run. The engine hashes the source before discovery and after analysis, including ordinary failure/interruption paths, then writes a partial or complete report with an explicit status. Read failures, content caps, truncated history and unsupported artifacts remain visible. Outputs record configuration, tool versions and individual statuses for reproducibility. The audit log records metadata reads and native command arguments without embedding file contents.

Full inventory/findings/events are retained in JSON; timeline CSV neutralizes common spreadsheet formula prefixes. HTML escapes evidence metadata and does not link or embed recovered evidence. A fixed theme controller provides System/Light/Dark settings, follows operating-system preferences and stores only the selected theme locally where browser storage is available. Its exact SHA-256 is authorized in the Content Security Policy; no evidence values are interpolated into executable code. Finally, a manifest hashes every other case output. No service or database server is needed.

## Versioned ML features and validation

Version 1.3 adds content-v3 revision 1 with tail entropy, tail printable fraction and log trailing-image byte count. Header and tail byte statistics each sample at most 64 KiB; structural parsing uses the already bounded complete extracted bytes. The original 17-feature prefix remains compatible with content-v2 models. New training can impose a validation FPR budget; declared source families supplement image/content overlap checks. See `EXPANDED_TRAINING.md` for the frozen protocol, controlled results, and the unresolved high false-positive rate of the rules-OR-ML union.

Content features sample at most 64 KiB, including header entropy and entropy variation across 4 KiB windows, byte ratios, type/extension groups, log size and deletion metadata. Existing rule flags are not inputs. Features are stored only after a complete byte extraction, with an explicit schema. Legacy feature/model formats require re-analysis and retraining.

Dataset manifests define image-level train, validation and test splits. At least two train images and a distinct validation image are required. The forest is fit on training files only; a fixed candidate threshold grid is evaluated on validation F1, breaking ties by lower FPR then higher threshold. Training never opens test case files or labels. Model export is checked numerically against scikit-learn predictions. The benchmark loads provenance to reject image/content overlap, freezes the threshold, and compares rules, ML and their union on the same fully read test files. Per-file decisions, confusion matrices, top-k ranking metrics and excluded labels are exported.

Native stdout is bounded (64 MiB per metadata command by default), and inventory is bounded separately (250,000 entries across partitions). Failed native extraction bytes consume the total read budget. Operational failures do not become successful reads. Artifact parsing has its own complete/truncated/incomplete/error status, distinct from byte extraction. Evaluation does not count incomplete activity extraction as a clean true negative. Manifests reject empty mappings, missing required files, malformed hashes, path escapes and unexpected outputs.

## Desktop application

`desktop.py` provides a monochrome Tk/ttk interface with light/dark styles. `desktop_support.py` validates the form, manages local preferences, imports bounded case metadata and runs the engine in a spawned process. Only small progress/result messages cross the process queue; the GUI never parses a disk image. Tk widgets are accessed only on the UI thread. Library selection, recent cases, log display, opening reports and output verification are separate from analysis. Live logs are bounded while the engine's audit log stays in the case.

Cancellation uses a process-shared event. Hashing checks between blocks, and native process watchers terminate a blocked read on cancellation. The engine then hashes the source again and writes an explicitly interrupted partial report. Cancelling before the initial hash finishes cannot establish integrity; a real before/after mismatch still produces an integrity failure. The window waits for safe finalization if closed during a job.

Portable Windows builds bundle Python/Tk, HTML/theme assets, Pillow/Jinja2 and Sleuth Kit. They exclude training-only scientific dependencies; optional JSON model inference remains available. The source CLI still supports training. The executable can find the bundled native tools without relying on PATH. A selected filesystem override passes `-f` to filesystem commands, never to the partition-table parser, and is recorded as a warning in the report.
