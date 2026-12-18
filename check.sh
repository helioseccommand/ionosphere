#!/usr/bin/env bash
set -euo pipefail
make test
make all
make check-aarch64
make check-licenses
echo "ionosphere: checks OK"
