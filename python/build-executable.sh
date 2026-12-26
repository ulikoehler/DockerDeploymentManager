#!/bin/sh
# Build a standalone linux executable as python/dist/ddm-client.
set -eu
cd "$(dirname "$0")"

PYTHON=${PYTHON:-python3}
if [ ! -x .venv-exe/bin/python ]; then
    "$PYTHON" -m venv .venv-exe
fi
./.venv-exe/bin/pip install -q -e '.[exe]'
./.venv-exe/bin/pyinstaller \
    --clean --noconfirm --onefile --name ddm-client --specpath build \
    --collect-submodules pkcs11 \
    --collect-submodules fido2 --collect-data fido2 \
    pyinstaller_entry.py

printf '%s\n' "built $(pwd)/dist/ddm-client"
