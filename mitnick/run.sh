#!/bin/bash
set -euo pipefail

cd /app

python3 attack.py "$@"
