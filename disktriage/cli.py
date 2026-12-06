import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .backend import BackendError, find_tools
from .engine import Config, run
from .evaluate import evaluate
from .rules import DEFAULT_KEYWORDS


def positive(value):
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError("Must be positive")
    return value


def nonnegative(value):
    value = int(value)
    if value < 0:
        raise argparse.ArgumentTypeError("Must be nonnegative")
    return value


def parser():
    root = argparse.ArgumentParser(description="DiskTriage: read-only forensic triage of raw disk images")
    root.add_argument("--version", action="version", version=__version__)
    commands = root.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="Check Sleuth Kit installation")
    doctor.add_argument("--tsk-bin")
    scan = commands.add_parser("analyze", help="Analyze a raw disk or partition image")
    scan.add_argument("image")
    scan.add_argument("--out", required=True, help="New case output directory")
    scan.add_argument("--tsk-bin", help="Directory containing mmls, fsstat, fls and icat")
    scan.add_argument("--offset", type=nonnegative, help="Explicit filesystem offset in sectors")
    scan.add_argument("--filesystem", choices=("ntfs", "ext2", "ext3", "ext4", "fat12", "fat16", "fat32", "exfat", "ufs1", "ufs2"), help="Explicit filesystem view for ambiguous images; default is automatic")
    scan.add_argument("--sector-size", type=positive, default=512)
    scan.add_argument("--max-file-mb", type=positive, default=64)
    scan.add_argument("--max-total-mb", type=positive, default=2048)
    scan.add_argument("--max-files", type=positive, default=100000)
    scan.add_argument("--max-entries", type=positive, default=250000, help="Inventory entry limit across partitions")
    scan.add_argument("--max-listing-mb", type=positive, default=64, help="Maximum stdout per metadata command")
    scan.add_argument("--max-history", type=positive, default=10000)
    scan.add_argument("--timeout", type=positive, default=120, help="Per-command timeout in seconds")
    scan.add_argument("--entropy-threshold", type=float, default=7.8)
    scan.add_argument("--keywords", help="Comma-separated replacement for the default keyword list")
    scan.add_argument("--model", help="Experimental content-v2/v3 JSON Random Forest (opt-in)")
    score = commands.add_parser("evaluate", help="Compare a case to planted ground truth")
    score.add_argument("case")
    score.add_argument("truth")
    score.add_argument("--out", help="Write evaluation JSON to a new file")
    model = commands.add_parser("train", help="Train optional Random Forest from labelled scanned files")
    model.add_argument("dataset", help="Dataset manifest with independent train/validation cases")
    model.add_argument("--out", required=True)
    model.add_argument("--max-validation-fpr", type=float, help="Choose maximum recall under this validation false-positive-rate budget (0..1)")
    model.add_argument("--feature-schema", choices=("content-v2", "content-v3"), default="content-v3")
    compare = commands.add_parser("benchmark", help="Compare rules, ML and hybrid on held-out labelled images")
    compare.add_argument("dataset")
    compare.add_argument("--model", required=True)
    compare.add_argument("--out", required=True, help="New benchmark output directory")
    verify = commands.add_parser("verify", help="Verify all files against an output manifest")
    verify.add_argument("case_directory")
    commands.add_parser("gui", help="Open the desktop application")
    return root


def verify_case(directory):
    from .integrity import verify_outputs
    result = verify_outputs(directory)
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


def main(argv=None):
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "gui":
            from .desktop import main as desktop_main
            desktop_main()
            return 0
        if arguments.command == "doctor":
            tools = find_tools(arguments.tsk_bin)
            import subprocess
            for name, path in tools.items():
                check = subprocess.run([path, "-V"], capture_output=True, timeout=10)
                if check.returncode:
                    raise BackendError(f"{name} could not run: {check.stderr.decode('utf-8', 'replace')}")
                print(f"{name}: {path}")
            return 0
        if arguments.command == "analyze":
            if not 0 < arguments.entropy_threshold <= 8:
                raise ValueError("Entropy threshold must be greater than 0 and at most 8")
            keywords = tuple(w.strip().lower() for w in arguments.keywords.split(",") if w.strip()) if arguments.keywords is not None else DEFAULT_KEYWORDS
            if any(len(w) > 128 for w in keywords) or len(keywords) > 100:
                raise ValueError("At most 100 keywords of at most 128 characters are supported")
            config = Config(image=arguments.image, output=arguments.out, tsk_bin=arguments.tsk_bin,
                            offset=arguments.offset, sector_size=arguments.sector_size,
                            max_file_mb=arguments.max_file_mb, max_total_mb=arguments.max_total_mb,
                            max_files=arguments.max_files, max_history=arguments.max_history,
                            timeout=arguments.timeout, entropy_threshold=arguments.entropy_threshold,
                            keywords=keywords, model=arguments.model)
            config.max_entries = arguments.max_entries
            config.max_listing_mb = arguments.max_listing_mb
            config.filesystem = arguments.filesystem
            result = run(config)
            print(f"{result['status']}: {Path(arguments.out).resolve() / 'report.html'}")
            if result.get("error"):
                print(result["error"], file=sys.stderr)
            if result["status"] == "integrity_failed":
                return 3
            if result["status"] == "interrupted":
                return 130
            return 1 if result["status"] == "failed" else 0
        if arguments.command == "evaluate":
            result = evaluate(arguments.case, arguments.truth)
            if arguments.out:
                with Path(arguments.out).open("x", encoding="utf-8") as stream:
                    json.dump(result, stream, indent=2)
            print(json.dumps(result, indent=2))
            return 0
        if arguments.command == "train":
            from .ml import train
            print(json.dumps(train(arguments.dataset, arguments.out, arguments.max_validation_fpr, arguments.feature_schema), indent=2))
            return 0
        if arguments.command == "benchmark":
            from .benchmark import benchmark
            result = benchmark(arguments.dataset, arguments.model, arguments.out)
            print(json.dumps({"metrics": result["metrics"], "evaluated_files": result["evaluated_files"],
                              "coverage": result["coverage"], "report": str(Path(arguments.out).resolve() / "report.html")}, indent=2))
            return 0
        if arguments.command == "verify":
            return verify_case(arguments.case_directory)
    except (OSError, ValueError, KeyError, BackendError, ImportError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
