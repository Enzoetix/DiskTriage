# Security analysis and limitations

## Evidence preservation

The analysis path reads one regular raw image file and uses Sleuth Kit read commands. It never mounts, repairs, formats, edits, or executes evidence. Python hashing opens the source with `rb`; tool invocation offers no write operation. Extracted databases, sidecars and recovered files are separate copies. New case directories prevent accidental overwriting of earlier results.

Whole-image SHA-256 is recorded before and after analysis. Equality establishes that the bytes observed at those two points match. It cannot establish chain of custody or exclude temporary modification/restoration by another process. The tool is not a hardware write blocker and cannot prevent external writers. Source size/modification-time changes are also reported. Acquisition and preservation procedures remain the investigator's responsibility.

## Handling untrusted evidence

Arguments are passed as subprocess lists, not shell strings. Metadata addresses must match a numeric format before extraction. Source paths never become output paths, and deleted content receives an inert `.bin` suffix. Reports escape filenames, URLs and titles. Their Content Security Policy allows only the exact SHA-256 of the fixed theme controller and blocks other scripts and external resources. The controller reads/stores only a theme preference; evidence values are never inserted into its code. Evidence URLs remain text. CSV values with common formula prefixes receive an apostrophe.

SQLite queries are fixed statements with parameterized limits. The database is a disposable copy, opened read-only with trusted schema disabled and a progress timeout. Parser offsets are checked; images are inspected without decoding full pixel arrays, and content extraction/entropy sampling have explicit limits. Optional models use validated numeric JSON trees, never pickle deserialization. Native commands have timeouts and failed output is removed.

These measures do not constitute a security sandbox. Sleuth Kit, SQLite, Pillow and ZIP central-directory parsing process attacker-controlled structures and may contain vulnerabilities. Native metadata stdout and inventory now have separate explicit limits, but can still consume substantial memory within those limits. Failed native extraction bytes consume the read budget. Native stderr goes to a temporary file and is time-limited, not byte-limited; these controls are not operating-system resource isolation. Use an isolated environment for hostile images and keep dependencies updated. Recovered bytes may be malicious; the tool never opens them as programs.

## Detection limits

- Magic-byte identification covers a finite set of formats. A PE signature is an indicator, not executable validation; text/script disguises and polyglots may be missed.
- High entropy occurs naturally in compressed media and archives. A recognized compressed format receives a lower score, but benign compressed files can still be flagged.
- Appended-data checks inspect JPEG EOI and PNG IEND structure. They do not decode LSB steganography, detect all malformed images, or prove the purpose of trailing data.
- The oversized-image rule uses a deliberately generous pixel-based threshold. Large metadata may trigger it legitimately; smaller hidden payloads may evade it.
- Keywords are configurable and use token-like boundaries, including underscore separators. Percent-encoded activity URLs are decoded once for matching. Context, language and obfuscation can cause both misses and false positives.
- Deletion, named streams and shortcut presence are often legitimate. Their scores are leads for review.
- Matching the expected recovered byte count does not establish correct historical content. Deleted clusters and MFT entries may have been reused. Reallocated entries are deliberately not read as the former file.
- Sleuth Kit may recover fragmented files when intact metadata supplies data runs; raw carving of missing/heavily fragmented metadata is not implemented. Original parent paths may be unavailable, particularly for orphan entries or deleted directories.
- NTFS system records and `$FILE_NAME` attribute payloads are inventoried without content rules. Metadata caps can leave whole file content unexamined; the report records that coverage.
- Browser schemas differ across versions. Unsupported/corrupt schemas produce warnings. Missing WAL data, stale sidecars, row limits and deleted databases can leave activity incomplete.
- Shell Link IDList/ExtraData target resolution, Jump Lists, registry recent-file lists, browser downloads, cookies and document-content keyword extraction are outside this implementation.
- Filesystem, browser and shortcut timestamps can be inaccurate or manipulated. UTC normalization does not establish authenticity or user intent.

## Explicit exclusions

No encrypted-volume decryption, memory/mobile forensics, real-time monitoring, container/split-image parsing, general file carving or general steganalysis is implemented. ext4 support is basic metadata/content triage via Sleuth Kit, not parity with Windows artifact extraction. Native executables are not sandboxed. Analysis is a prototype for triage, not a replacement for a validated forensic suite.

## Reports, logs and privacy

Case outputs can contain sensitive filenames, URL history, recovered data and host paths. Outputs are local; no analysis data is uploaded. Temporary extraction uses the operating system's temporary directory and is cleaned up during normal execution. A crash or forced termination can leave temporary data; normal deletion does not securely erase SSD storage. The offline HTML never embeds recovered content.

`manifest.json` checks the case files relative to its recorded hashes. It has no external trust anchor or signature; an attacker who can rewrite the manifest and outputs can defeat that check. Preserve a trusted external manifest/hash when needed. Hard termination, full disks or permission failures may prevent final hashing/report generation; do not interpret absent output as success.

## Lessons from validation

Two NTFS details mattered in practice: deleted regular files may start with `-` in the name-type column, and bodyfile output includes `$FILE_NAME` records alongside `$DATA`. Treating the first as the content type missed recoverable files; treating the second as ordinary content duplicated analysis. Tests now cover both. Chrome's committed WAL-only fixture also verifies that reading just the main History database can miss real visits.

## Model and evaluation hardening

V2 inference uses bounded byte features, not the detector's own rule decisions. Models are finite numeric JSON trees with checked child indices, one rooted tree and no cycles/shared nodes. The exact bytes loaded are hashed before use, avoiding a later file read being misrepresented as the loaded model. Legacy rule-derived models are rejected. Independent image splits and cross-split content-hash checks reduce evaluation leakage; scenario labels remain a human/dataset trust assumption, not a cryptographic fact. Synthetic related scenarios can still share generative patterns and overstate generalization.

The benchmark's hybrid mode is a union: it cannot remove existing rule false positives. Results therefore do not justify enabling ML for every case. The system keeps ML opt-in, labels its outputs experimental and warns when the current source image appears in model development provenance.

## Desktop and public fixture handling

The desktop application validates raw input formats, numeric limits, explicit filesystem choices and new case destinations before spawning work. Existing cases are never overwritten. Imported case JSON is parsed in a background thread with a 256 MiB size limit and validated summary/integrity fields. The desktop does not execute recovered data. Its optional theme and recent-case preferences remain in per-user local storage; read-only profiles do not block analysis.

Demo archives are fetched from fixed upstream URLs and SHA-256 checked before extraction, with member traversal/symlink and uncompressed-size checks. Source licenses are retained. Downloaded images remain read-only during validation. Multi-filesystem fixtures are not silently forced to NTFS; only an explicit operator/library view selects NTFS, with a recorded warning that other views exist. A source hash match does not imply that every filesystem view was examined.
