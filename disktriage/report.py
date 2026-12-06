from collections import defaultdict
from datetime import datetime
import base64
import hashlib
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape


def write_report(output, result):
    environment = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                              autoescape=select_autoescape(["html"]))
    def readable_time(value):
        try:
            return datetime.fromisoformat(value).strftime("%d %b %Y · %H:%M:%S") if value else "Unknown time"
        except (TypeError, ValueError):
            return str(value)

    def file_size(value):
        size = float(value)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024 or unit == "TB":
                return f"{size:,.0f} {unit}" if unit == "B" else f"{size:,.1f} {unit}"
            size /= 1024

    environment.filters["readable_time"] = readable_time
    environment.filters["file_size"] = file_size
    # Only this fixed controller is authorized by the report's CSP.
    theme_script = (Path(__file__).parent / "templates" / "theme.js").read_text(encoding="utf-8")
    theme_hash = base64.b64encode(hashlib.sha256(theme_script.encode("utf-8")).digest()).decode("ascii")
    grouped = defaultdict(list)
    for finding in result["findings"]:
        grouped[finding["file_id"]].append(finding)
    files = sorted((f for f in result["files"] if f["content_status"] != "metadata_only"),
                   key=lambda item: (-item["score"], item["path"]))
    priorities = {"High": 0, "Medium": 0, "Low": 0, "Unflagged": 0}
    for file in files:
        label = "High" if file["score"] >= 70 else "Medium" if file["score"] >= 40 else "Low" if file["score"] else "Unflagged"
        priorities[label] += 1
    rule_files = defaultdict(set)
    for finding in result["findings"]:
        rule_files[finding["rule"]].add(finding["file_id"])
    rules = sorted(((rule, len(ids)) for rule, ids in rule_files.items()), key=lambda pair: (-pair[1], pair[0]))
    complete = sum(f["content_status"] == "complete" for f in files)
    dashboard = {"priorities": priorities, "rules": rules, "largest_rule": max((count for _, count in rules), default=1),
                 "regular_files": len(files), "complete": complete,
                 "coverage": round(complete / len(files) * 100) if files else 0,
                 "source_name": result["image"].replace("\\", "/").rsplit("/", 1)[-1],
                 "recovered": sum(bool(f["recovered_path"]) for f in files)}
    # Full machine-readable data is always available; keep the HTML usable on large images.
    html = environment.get_template("report.html").render(case=result, files=files[:10000],
                                                           findings=grouped, events=result["events"][:10000], dashboard=dashboard,
                                                           theme_script=theme_script, theme_hash=theme_hash)
    (Path(output) / "report.html").write_text(html, encoding="utf-8")
