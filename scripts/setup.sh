#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test,ml]'
.venv/bin/python -m disktriage doctor
echo 'Ready. Use .venv/bin/python -m disktriage analyze IMAGE.img --out cases/case-001'
