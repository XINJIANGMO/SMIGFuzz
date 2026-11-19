#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
export SMIGFUZZ_MODEL="${SMIGFUZZ_MODEL:-gpt-4o}"
export SMIGFUZZ_BASE_URL="${SMIGFUZZ_BASE_URL:-https://api.openai.com/v1}"
exec "${SMIGFUZZ_PYTHON:-python3}" src/main.py \
  --time 43200 --enable-component-rag --component-rag-mode hybrid "$@"
