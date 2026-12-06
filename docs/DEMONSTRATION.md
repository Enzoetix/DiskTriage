# Demonstrating the desktop app

Double-click `Launch DiskTriage.vbs`, or `output/app/DiskTriage/DiskTriage.exe`. The portable app needs its entire folder, including `_internal`; no Python installation is needed on the demonstration machine. Copy `demo/public-library` separately if demonstrating away from this checkout.

## Suggested sequence

1. Show the light/dark switch and the New investigation page. Explain that the original disk image is read-only and results go into a new case folder.
2. Select Demo images and choose **8-jpeg-search**. Its source is Brian Carrier's public DFTT #8 fixture, about 9.8 MiB. Click Use selected image, enter a new case name, and start analysis.
3. Show the stage messages and elapsed time. The window remains responsive because analysis runs in a worker process. No fabricated percentage is displayed.
4. When complete, point out the **17 regular files**, **12 flagged files**, **two recoveries**, and the source **MATCH** result observed in local validation. Counts are detector outputs, not claims that every flag is malicious.
5. Open the dashboard. Review extension mismatches and the NTFS alternate data stream. Explain why image/document/archive carving is outside this prototype.
6. Show Verify saved outputs, then Recent cases. Reopen the case without rerunning analysis.
7. For a second example select **10-ntfs-disk**. Explain that its partitions deliberately contain two valid filesystem views. Automatic detection refuses to guess; the library explicitly selects NTFS, and the saved report warns about that choice. Local validation read six regular NTFS file entries from the whole-disk variant. The three standalone partition variants each exposed three regular NTFS entries.
8. For the project's planted browser-history/deleted-file scenario, browse to `demo/disk.img` and use a fresh case name. The original custom fixture remains the clearest demonstration of Chrome WAL history, Firefox visits, shortcut parsing and the known deleted-file recovery hash.

## Public images downloaded

The library contains six raw files from three pinned official archives:

- `8-jpeg-search/8-jpeg-search.dd`
- `10-ntfs-autodetect/10-ntfs-disk.dd`
- `10-ntfs-autodetect/10-ntfs-part1.dd`
- `10-ntfs-autodetect/10-ntfs-part2.dd`
- `10-ntfs-autodetect/10-ntfs-part3.dd`
- `3-kwsrch-ntfs/ntfs-img-kw-1.dd`

The keyword-search image is useful for file inventory/type checks, but the program does not implement its original full-content keyword-search challenge. It produced ten regular entries and three rule-flagged files during local validation. Do not describe this as successful full-content keyword recovery.

All archive SHA-256 values were checked against the pinned downloader manifest, and all six image MD5 values matched the author's historical index documentation. All six source images retained equal before/after SHA-256 hashes during analysis. The four #10 images produced expected ambiguity failures in automatic mode, and successful explicit NTFS analyses with warnings. Original source documents and GNU GPL licenses remain beside the images.

## ML discussion

ML stays optional under Advanced settings. The updated v1.3 app accepts content-v2/v3 JSON models. Select `output/expanded-training/expanded-v3.json`, or the copy under the portable app's `models` folder. Review `output/expanded-training/expanded-v3/report.html` and `docs/EXPANDED_TRAINING.md` for the controlled held-out results. The combined rules-OR-ML flagged-file count does not have the ML-only accuracy. Do not present a prediction as proof of wrongdoing. No LLM is present.

Two additional downloaded source images are available at `demo/expanded-training/raw/ntfs-storage.raw` and `demo/expanded-training/raw/canon-card.raw`. Browse to them directly for a public storage/camera example; they are separate from the six-entry desktop library. The Canon image is detected as FAT12. Source documents, reference checksums and original E01 files remain under `demo/expanded-training/sources`.

## Desktop validation

The test suite passes 74 tests, including background-process analysis, cancellation, form validation, prevention of output overwrite, malformed local state, library/archive traversal, explicit filesystem argument routing, model compatibility, source-family leakage and FPR-constrained threshold selection. Actual Windows UI checks exercised theme switching, library selection and analysis with the retrained model. The portable build is tested with its bundled native tools; its source hash and output manifest verified after the v3-model run.
