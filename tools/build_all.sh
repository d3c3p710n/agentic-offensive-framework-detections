#!/bin/sh
# Rebuild everything that is generated. Usage: tools/build_all.sh CLONES_DIR [--fetch]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
[ $# -ge 1 ] || { echo "usage: tools/build_all.sh CLONES_DIR [--fetch]" >&2; exit 2; }
clones=$1; shift
python3 research/build_records.py --clones "$clones" "$@"
python3 tools/gen.py
python3 tools/manual.py
python3 tests/test_app.py
(cd tools && python3 app_docs.py && python3 build_repo.py)
