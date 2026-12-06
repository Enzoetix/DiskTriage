> The original measurements below document the initial prototype. The hardened v2 classifier, independent-image experiment and current test results are documented in [VALIDATION_V2.md](VALIDATION_V2.md). The old single-case ML experiment is not the current training method.

# Evaluation report

Validation date: 8 November 2026. Platform: Windows, Python 3.13, Sleuth Kit 4.15.0. Fixture generation used Ubuntu 24.04 under WSL and ntfs-3g. The measurements below are observed local results, not performance guarantees.

## Custom NTFS image

The reproducible fixture contains an MBR partition starting at sector 2048, a 64 MiB NTFS filesystem, deleted resident-file content, a disguised PE signature, extension mismatches, appended PNG data, deterministic high-entropy bytes, suspicious filename keywords, a Unicode Windows shortcut, Chrome history with a committed WAL-only visit, Firefox history and six ordinary clean files.

Command:

```text
python -m disktriage analyze demo/disk.img --out cases/demonstration
python -m disktriage evaluate cases/demonstration/case.json demo/truth.json --out cases/demonstration-evaluation.json
python -m disktriage verify cases/demonstration
```

| Measure | Observed result |
|---|---:|
| Expected file/rule detections | 10 |
| Detected / missed | 10 / 0 |
| Detection rate for planted rule pairs | 100% |
| Fully scanned clean controls | 6 |
| Clean controls flagged | 0 |
| False-positive rate on these controls | 0% |
| Deleted-file recovery reference hashes matched | 1 / 1 |
| Browser visit events | 2 |
| Source SHA-256 before/after | Equal |
| Analysis wall time, including both source hashes | 1.040 seconds |
| Case output manifest verification | All eight outputs matched |

These are small, deliberately constructed samples. The rates do not estimate performance on real investigations. The six clean controls are uncomplicated documents/images and are not representative of compressed, encrypted or unusual benign files.

The standalone `demo/volume.img` was also analyzed successfully at offset zero, including optional model inference. Both forms preserved source SHA-256 integrity.

## Independent public NTFS recovery benchmark

Dataset: Brian Carrier, DFTT **NTFS Undelete Test #1**, February 2004, fetched from the official Sleuth Kit test-data repository. The original image is approximately 6 MiB, with published reference hashes and a retained GPL license. The download helper pins the repository commit and archive SHA-256. See `THIRD_PARTY.md` for attribution and links.

DiskTriage recovered all eight deleted files plus the deleted alternate data stream. Every recovered stream matched the author's historical MD5 reference:

| Stream | Reference MD5 matched |
|---|---|
| `res1.dat` | Yes |
| `sing1.dat` | Yes |
| `mult1.dat` | Yes |
| `mult1.dat:ADS` | Yes |
| `frag1.dat` | Yes |
| `frag2.dat` | Yes |
| `dir1/mult2.dat` | Yes |
| `dir1/dir2/frag3.dat` | Yes |
| `sing2.dat` | Yes; exposed under `$OrphanFiles` because its former parent record was reused |

The public test independently verifies resident data, nonresident data, metadata-described fragments, deleted-directory contents, alternate streams and orphan handling. This is metadata-based recovery, not fragmented raw carving. Source SHA-256 remained equal before/after. The historical reference MD5 values are used solely for compatibility with the benchmark; DiskTriage records SHA-256 for source and extracted data.

No public-image suspiciousness precision/recall claim is made: this benchmark supplies deleted-content recovery truth, not labels for the tool's concealment rules.

## ext4 stretch goal

A 32 MiB ext4 image built with `mke2fs -t ext4 -d` was analyzed on Windows through the same backend. The filesystem was recognized, an ordinary text file was extracted with the expected SHA-256, and source integrity matched. This validates basic ext4 metadata/content analysis. Deleted ext4 recovery and Windows-specific artifact parity are not claimed.

To reproduce the optional ext4 fixture on Linux/WSL, create a new source directory containing `readme.txt` with the exact bytes `Ordinary file\n`, create a new 32 MiB raw file and format it with `mke2fs -F -t ext4 -d SOURCE IMAGE`. Copy it to `demo/ext4.img` for the automated test. Only format a newly created disposable fixture.

## Automated and presentation checks

The initial local suite passed **22 tests**, with no skipped tests in this environment. Real-image integration tests explicitly skip if local fixtures or the external backend are missing on another machine.

Checks cover real NTFS partition discovery, all custom ground-truth matches, deleted recovery hashes, public reference recoveries, ext4 extraction, Chrome WAL handling, Firefox timestamp conversion, Unicode/local Shell Link parsing, truncated binary structures, extension signatures, ZIP-based Office identification, entropy, image marker boundaries, deleted NTFS bodyfile semantics, pipe-containing filenames, failed/oversized/timed-out extraction cleanup, source mutation detection, failed-case reporting, HTML escaping, output tamper detection, JSON model prediction/cycle rejection and coverage-aware evaluation.

The report was opened in headless Microsoft Edge at 1440px desktop and 390px mobile widths. Both layouts had no horizontal overflow. Visual review confirmed legible integrity hashes, summary cards and prioritized entries. The later monochrome theme update was checked for light/dark switching, system preference changes, persistence after reload and mobile layout. Its only script is a fixed, CSP hash-authorized theme controller; the report uses no external resources.

## Historical v1 ML experiment (superseded)

The custom labelled sample trained a 64-tree Random Forest with fixed seed 42, depth at most eight and a stratified 25% holdout. It used nine training files and four holdout files; this tiny holdout classified all four correctly. JSON model loading and a full image analysis with model inference succeeded.

This result is an implementation smoke test only. The data are small and artificial, and features include indicators from the existing rules. The model does not demonstrate independent forensic detection ability or generalization. Use unrelated images, more diverse clean files, case-separated evaluation and larger labels before drawing any accuracy conclusions.

## Remaining experimental limits

Broad validation on large real Windows images, newer browser schema variants, damaged NTFS metadata, 4Kn/GPT multi-partition media and representative benign archives remains outside the measured results above. The corresponding options and error paths exist, but the limited fixtures cannot establish comprehensive coverage. NIST CFReDS/Digital Corpora collections are documented resources, not claimed as tested datasets. See `SECURITY.md` for operational and detection limitations.
