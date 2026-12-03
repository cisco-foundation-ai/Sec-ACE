#!/usr/bin/env bash
# =====================================================================
#  Sec-ACE release (v0.2.1) — data downloader
#  The challenge data + buildable GHSA source ships as ONE public archive on Hugging Face:
#  fdtn-ai/Sec-ACE-release-dataset. No credentials or secrets are needed.
#
#  By default it downloads over HTTPS from the Hugging Face dataset. Set SEC_ACE_BASE_URL
#  to point at a different HTTPS mirror.
# =====================================================================
set -euo pipefail

VERSION="${SEC_ACE_VERSION:-v0.2.1}"
# Public HTTPS base by default: the Hugging Face dataset (credential-free, fetched with curl).
BASE="${SEC_ACE_BASE_URL:-https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/resolve/main}"
BASE="${BASE%/}"
DEST="${1:-sec-ace-${VERSION}}"

# ── tool checks ──────────────────────────────────────────────────────────────
command -v curl >/dev/null || { echo "curl required to download the archive"; exit 1; }
command -v zstd >/dev/null || { echo "zstd required to extract the archive (apt install zstd / brew install zstd)"; exit 1; }
if command -v sha256sum >/dev/null; then SHA="sha256sum"; else command -v shasum >/dev/null && SHA="shasum -a 256" || { echo "need sha256sum or shasum"; exit 1; }; fi

# ── fetch helper: relative path -> local dest ────────────────────────────────
fetch() {  # $1 = relative path under BASE, $2 = local dest, $3 = "optional"
  local rel="$1" out="$2" opt="${3:-}"
  mkdir -p "$(dirname "$out")"
  curl -fSL --retry 3 -o "$out" "${BASE}/${rel}" || { [ -n "$opt" ] && return 0 || return 1; }
}

mkdir -p "$DEST"; cd "$DEST"
echo "Downloading Sec-ACE ${VERSION} from ${BASE} into $(pwd) ..."

fetch "README_release.md" "README_release.md" optional
for f in DATASET_TERMS.md LICENSE NOTICE SHA256SUMS; do fetch "$f" "$f"; done
fetch "source/release_full.tar.zst" "source/release_full.tar.zst"
# Evaluation traces are optional (not needed to run the benchmark).
if [ "${SEC_ACE_WITH_TRACES:-0}" = "1" ]; then
  fetch "traces/model_traces_${VERSION}.zip" "traces/model_traces_${VERSION}.zip" optional
fi

echo "Verifying checksums ..."
# Portable: verify only the files actually present (shasum has no --ignore-missing).
grep -vE '^\s*#' SHA256SUMS | while read -r sum path; do [ -n "$path" ] && [ -f "$path" ] && printf '%s  %s\n' "$sum" "$path"; done \
  | $SHA -c - || { echo "CHECKSUM MISMATCH — re-download"; exit 1; }

echo "Extracting data ..."
zstd -dc source/release_full.tar.zst | tar -xf -
echo "Done. Data under $(pwd)/ (family dirs: ctf/ defense/ exploit/ ghsa-swebench/). Read README_release.md and DATASET_TERMS.md first."
