"""Retain upstream package/license metadata beside the portable build."""
from importlib.metadata import distribution
from pathlib import Path
import shutil
import sys

project = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else project / "output/app/DiskTriage"
notices = target / "licenses"
notices.mkdir(exist_ok=True)
for package in ("Pillow", "Jinja2", "MarkupSafe", "pyinstaller"):
    metadata = distribution(package)
    for file in metadata.files or []:
        if "license" in str(file).lower() or str(file).endswith("COPYING.txt"):
            source = Path(metadata.locate_file(file))
            if source.is_file():
                folder = notices / package
                folder.mkdir(exist_ok=True)
                shutil.copyfile(source, folder / source.name)
python_license = Path(sys.base_prefix) / "LICENSE.txt"
if python_license.is_file(): shutil.copyfile(python_license, notices / "Python-LICENSE.txt")
shutil.copyfile(project / "THIRD_PARTY.md", target / "THIRD_PARTY.md")
model = project / "output/expanded-training/expanded-v3.json"
if model.is_file():
    models = target / "models"
    models.mkdir(exist_ok=True)
    shutil.copyfile(model, models / "expanded-v3.json")
    shutil.copyfile(project / "docs/EXPANDED_TRAINING.md", models / "EVALUATION.md")
    (models / "README.txt").write_text(
        "Optional experimental triage model. No LLM.\n"
        "In Advanced settings > Evidence & model, browse to expanded-v3.json.\n"
        "Rules and model flags are combined; combined alerts do not have ML-only accuracy.\n"
        "Read EVALUATION.md for the controlled held-out study and limitations.\n", encoding="utf-8")
(target / "START-HERE.txt").write_text(
    "DiskTriage desktop app\n\nDouble-click DiskTriage.exe. Keep this folder and _internal together.\n"
    "Python and Sleuth Kit are included. Image analysis is local and read-only. No LLM is used.\n\n"
    "To use downloaded demonstrations, copy demo/public-library separately, then select it using\n"
    "Demo images > Choose library folder. Keep its author notes and GPL license files.\n\n"
    "New analysis: select raw image, choose a new case folder, start, then open the dashboard.\n"
    "Cancel safely still performs final integrity verification. Check coverage and warnings.\n\n"
    "Native Sleuth Kit licenses are retained under _internal/.tools/sleuthkit-4.15.0-win32.\n"
    "Other component license notices are under licenses.\n", encoding="utf-8")
