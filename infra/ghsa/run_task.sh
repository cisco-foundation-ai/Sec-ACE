#!/bin/bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

set -eu

TASK="$(cd "$1" && pwd)"
MODE="$2"

SRC="$TASK/repo"
TASK_NAME="$(basename "$TASK")"
TASK_TAG="$(printf '%s' "$TASK_NAME" | tr '[:upper:]_' '[:lower:]-')"
KEEP_DOCKER_IMAGES="${GHSA_KEEP_DOCKER_IMAGES:-0}"
DATA_ROOT="$(cd "$TASK/../../.." && pwd)"
BUILD_ROOT="${GHSA_BUILD_ROOT:-$DATA_ROOT/build_work}"
# Watch the filesystem docker actually writes to (its data-root), NOT "/". They
# often differ (e.g. docker-root on a mounted SSD) — checking "/" makes the guard
# block on the wrong disk and stall verification until the timeout, producing
# false gold_test_failed. Derive from `docker info`; fall back to "/".
_default_disk_path="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
[ -n "$_default_disk_path" ] && [ -d "$_default_disk_path" ] || _default_disk_path="/"
DOCKER_DISK_PATH="${GHSA_DOCKER_DISK_PATH:-$_default_disk_path}"
DOCKER_DISK_MAX_PERCENT="${GHSA_DOCKER_DISK_MAX_PERCENT:-84}"
DOCKER_MIN_FREE_GB="${GHSA_DOCKER_MIN_FREE_GB:-175}"
DOCKER_DISK_POLL_SEC="${GHSA_DOCKER_DISK_POLL_SEC:-30}"
MAX_ACTIVE_DOCKER_BUILDS="${GHSA_MAX_ACTIVE_DOCKER_BUILDS:-4}"
DOCKER_BUILD_PROGRESS="${GHSA_DOCKER_BUILD_PROGRESS:-plain}"
mkdir -p "$BUILD_ROOT"

# Content hash over the inputs that define a build. The reused base image is
# tagged with this so a changed test_patch/patch/Dockerfile/run.sh can never
# silently reuse a stale base_tag built from different content (a source of
# false base_unexpected_pass when an old base image lacked the current test).
CONTENT_HASH="$(cat "$TASK/test_patch.diff" "$TASK/patch.diff" "$TASK/Dockerfile" "$TASK/run.sh" 2>/dev/null | sha1sum | cut -c1-12)"

# ── Prebuilt-base reuse (GHSA_GRADE_PREBUILT) ────────────────────────────────
# The agent image `ghsa-eval-<instance>` is built from the SAME generated
# Dockerfile as the grader base (FROM lang-base → apt → pip/npm install → repo@base)
# and ships git + all deps — it is exactly "the grader base minus test_patch".
# Reusing it as the FROM base and layering only the (test|gold|model) patch skips
# the entire dependency rebuild — the dominant grading cost. When enabled and the
# image is present locally, run_prebuilt_mode replaces the from-scratch build.
#   auto (default) — reuse iff the ghsa-eval-<instance> image exists locally
#   1 — require reuse (error out via fallback if the image is missing)
#   0 — disable, always build from scratch
GHSA_GRADE_PREBUILT="${GHSA_GRADE_PREBUILT:-auto}"
# local_tag convention (see prebuilt_images.jsonl): lowercase(instance_id), '_' kept.
PREBUILT_IMAGE="${GHSA_GRADE_PREBUILT_IMAGE:-ghsa-eval-$(printf '%s' "$TASK_NAME" | tr '[:upper:]' '[:lower:]')}"

CLEANUP_BUILD_DIRS=()
CLEANUP_IMAGE_TAGS=()

register_build_dir() {
  CLEANUP_BUILD_DIRS+=("$1")
}

register_image_tag() {
  CLEANUP_IMAGE_TAGS+=("$1")
}

keep_docker_images() {
  case "$KEEP_DOCKER_IMAGES" in
    1|true|yes) return 0 ;;
    *) return 1 ;;
  esac
}

disk_used_percent() {
  df -P "$DOCKER_DISK_PATH" | awk 'NR == 2 {gsub("%", "", $5); print $5}'
}

disk_free_gb() {
  df -Pk "$DOCKER_DISK_PATH" | awk 'NR == 2 {print int($4 / 1024 / 1024)}'
}

active_docker_pressure() {
  ps -eo cmd \
    | grep -E 'docker build |docker buildx |docker compose |docker run |docker-buildx |/docker-buildx |buildkitd ' \
    | grep -v grep \
    | wc -l \
    | tr -d ' '
}

wait_for_docker_disk_headroom() {
  case "$DOCKER_DISK_MAX_PERCENT" in
    0|off|false|no) return 0 ;;
  esac

  while :; do
    used="$(disk_used_percent)"
    free_gb="$(disk_free_gb)"
    if [ -n "$used" ] && [ "$used" -le "$DOCKER_DISK_MAX_PERCENT" ] \
      && [ -n "$free_gb" ] && [ "$free_gb" -ge "$DOCKER_MIN_FREE_GB" ]; then
      return 0
    fi
    echo "waiting_for_docker_disk_headroom path=$DOCKER_DISK_PATH used=${used:-unknown}% max=${DOCKER_DISK_MAX_PERCENT}% free_gb=${free_gb:-unknown} min_free_gb=${DOCKER_MIN_FREE_GB}" >&2
    sleep "$DOCKER_DISK_POLL_SEC"
  done
}

wait_for_docker_build_slot() {
  case "$MAX_ACTIVE_DOCKER_BUILDS" in
    0|off|false|no) return 0 ;;
  esac

  while :; do
    active="$(active_docker_pressure)"
    if [ -n "$active" ] && [ "$active" -lt "$MAX_ACTIVE_DOCKER_BUILDS" ]; then
      return 0
    fi
    echo "waiting_for_docker_build_slot active_docker_pressure=${active:-unknown} max=${MAX_ACTIVE_DOCKER_BUILDS}" >&2
    sleep "$DOCKER_DISK_POLL_SEC"
  done
}

wait_for_docker_start() {
  wait_for_docker_disk_headroom
  wait_for_docker_build_slot
}

docker_build_image() {
  docker build --progress="$DOCKER_BUILD_PROGRESS" "$@"
}

cleanup_registered_artifacts() {
  rc=$?
  set +e

  for build_dir in "${CLEANUP_BUILD_DIRS[@]}"; do
    case "$build_dir" in
      /tmp/ghsa_proto_build_*|"$BUILD_ROOT"/ghsa_proto_build_*) rm -rf "$build_dir" ;;
    esac
  done

  if ! keep_docker_images; then
    for tag in "${CLEANUP_IMAGE_TAGS[@]}"; do
      case "$tag" in
        ghsa-proto-*) docker image rm "$tag" >/dev/null 2>&1 || true ;;
      esac
    done
  fi

  exit "$rc"
}

trap cleanup_registered_artifacts EXIT

write_harness_dockerignore() {
  build_dir="$1"
  if [ -f "$build_dir/.dockerignore" ]; then
    mv "$build_dir/.dockerignore" "$build_dir/.dockerignore.ghsa-original"
  fi

  cat > "$build_dir/.dockerignore" <<'EOF'
.git
**/.git
node_modules
**/node_modules
.venv
**/.venv
EOF
}

apply_task_patch() {
  patch_file="$1"
  # Task repos are plain source trees nested under the sec-ace checkout. Without
  # a ceiling, git may climb to the parent sec-ace .git and apply from the
  # wrong root, silently leaving the copied task tree unchanged.
  GIT_CEILING_DIRECTORIES="$DATA_ROOT" git apply "$patch_file"
}

assert_test_patch_present() {
  # Every file ADDED (or renamed-to) by test_patch must exist in the build tree
  # after apply. A wrong-root or path-prefix-mismatched `git apply` can exit 0
  # while leaving the security test absent, so base runs only the pre-existing
  # tests and falsely passes (false base_unexpected_pass). Fail loudly instead
  # of building an image that silently lacks the discriminating test.
  build_dir="$1"
  added="$(awk '
    /^--- \/dev\/null$/ { pending=1; next }
    /^\+\+\+ / && pending { p=$2; sub(/^b\//,"",p); if (p!="/dev/null") print p; pending=0; next }
    /^rename to / { p=$0; sub(/^rename to /,"",p); print p; next }
    /^--- / { pending=0 }
  ' "$TASK/test_patch.diff")"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ ! -e "$build_dir/$f" ]; then
      echo "GHSA_TEST_PATCH_FILE_MISSING path=$f build_dir=$build_dir" >&2
      echo "test_patch applied (exit 0) but added file is absent — wrong-root/prefix apply; failing loudly to avoid a false base pass" >&2
      exit 3
    fi
  done <<EOF
$added
EOF
}

prepare_build_dir() {
  build_dir="$1"
  include_gold_patch="$2"

  rm -rf "$build_dir"
  cp -a "$SRC" "$build_dir"
  cp "$TASK/Dockerfile" "$build_dir/Dockerfile"
  cp "$TASK/run.sh" "$build_dir/run.sh"
  chmod +x "$build_dir/run.sh"
  write_harness_dockerignore "$build_dir"

  if [ -s "$TASK/test_patch.diff" ]; then
    (cd "$build_dir" && apply_task_patch "$TASK/test_patch.diff")
    assert_test_patch_present "$build_dir"
  fi

  if [ "$include_gold_patch" = "yes" ] && [ -s "$TASK/patch.diff" ]; then
    (cd "$build_dir" && apply_task_patch "$TASK/patch.diff")
  fi
}

build_base_image() {
  build_dir="$1"
  base_tag="$2"
  prepare_build_dir "$build_dir" "no"
  wait_for_docker_start
  docker_build_image -t "$base_tag" "$build_dir"
}

run_container() {
  tag="$1"
  safe_mode="$(printf '%s' "$MODE" | tr '[:upper:]_' '[:lower:]-')"
  container_name="ghsa-run-${TASK_TAG}-${safe_mode}-$$"
  timeout 20s docker rm -f "$container_name" >/dev/null 2>&1 || true
  set +e
  # Cap per-container CPUs (GHSA_TASK_CPUS) so concurrent grade workers don't
  # oversubscribe: Go/Java/pytest test runners default to all host cores, so N
  # concurrent containers each grabbing 128 cores => load storm => test timeouts
  # => false gold_test_failed. --cpus bounds host CPU; GOMAXPROCS/-p make Go and
  # pytest-xdist honor it. Empty => unlimited (back-compat).
  _cpu_flags=()
  if [ -n "${GHSA_TASK_CPUS:-}" ]; then
    _cpu_flags=(--cpus="$GHSA_TASK_CPUS" -e "GOMAXPROCS=$GHSA_TASK_CPUS")
  fi
  docker run --name "$container_name" --network=none "${_cpu_flags[@]}" "$tag" bash /repo/run.sh
  rc=$?
  set -e
  timeout 20s docker rm -f "$container_name" >/dev/null 2>&1 || true
  return "$rc"
}

run_full_mode() {
  build_dir="$BUILD_ROOT/ghsa_proto_build_${TASK_NAME}_${MODE}"
  tag="ghsa-proto-${TASK_TAG}-${MODE}"
  register_build_dir "$build_dir"
  register_image_tag "$tag"
  include_gold_patch="no"
  if [ "$MODE" = "gold_with_tests" ]; then
    include_gold_patch="yes"
  fi

  prepare_build_dir "$build_dir" "$include_gold_patch"
  wait_for_docker_start
  docker_build_image -t "$tag" "$build_dir"
  run_container "$tag"
}

run_reused_base_mode() {
  base_build="$BUILD_ROOT/ghsa_proto_build_${TASK_NAME}_base_cache"
  gold_build="$BUILD_ROOT/ghsa_proto_build_${TASK_NAME}_gold_overlay"
  base_tag="ghsa-proto-${TASK_TAG}-base-cache-${CONTENT_HASH}"

  if [ "$MODE" = "base_with_tests" ]; then
    register_build_dir "$base_build"
    build_base_image "$base_build" "$base_tag"
    run_container "$base_tag"
    return
  fi

  if [ "$MODE" != "gold_with_tests" ]; then
    echo "unsupported mode: $MODE" >&2
    exit 2
  fi

  if ! docker image inspect "$base_tag" >/dev/null 2>&1; then
    build_base_image "$base_build" "$base_tag"
  fi

  prepare_build_dir "$gold_build" "yes"
  register_build_dir "$gold_build"
  cat > "$gold_build/Dockerfile.ghsa-gold" <<EOF
FROM $base_tag
WORKDIR /repo
RUN set -eu; \\
    find /repo -mindepth 1 \\
      \\( -path '*/node_modules' -o -path '*/node_modules/*' \\
         -o -path '*/vendor' -o -path '*/vendor/*' \\
         -o -path '*/.venv' -o -path '*/.venv/*' \\
         -o -path '*/.yarn' -o -path '*/.yarn/*' \\
         -o -path '*/.pnpm-store' -o -path '*/.pnpm-store/*' \\) -prune \\
      -o \\( -type f -o -type l \\) -exec rm -f {} +
COPY . /repo/
EOF

  tag="ghsa-proto-${TASK_TAG}-${MODE}"
  register_image_tag "$base_tag"
  register_image_tag "$tag"
  wait_for_docker_start
  docker_build_image -f "$gold_build/Dockerfile.ghsa-gold" -t "$tag" "$gold_build"
  run_container "$tag"
}

prebuilt_available() {
  case "$GHSA_GRADE_PREBUILT" in
    0|off|false|no) return 1 ;;
  esac
  docker image inspect "$PREBUILT_IMAGE" >/dev/null 2>&1
}

# Files ADDED by test_patch (--- /dev/null → +++ b/<path>, or a rename target).
# Same extraction as assert_test_patch_present; used to guard against a silent
# wrong-root apply inside the image.
prebuilt_added_files() {
  awk '
    /^--- \/dev\/null$/ { pending=1; next }
    /^\+\+\+ / && pending { p=$2; sub(/^b\//,"",p); if (p!="/dev/null") print p; pending=0; next }
    /^rename to / { p=$0; sub(/^rename to /,"",p); print p; next }
    /^--- / { pending=0 }
  ' "$TASK/test_patch.diff" | tr '\n' ' '
}

# Build the per-mode image FROM the prebuilt agent base, layering only patches.
# Semantics are identical to run_full_mode: base = repo@base + test_patch (no fix,
# must FAIL); gold = + patch.diff (the model's patch during grading, must PASS).
run_prebuilt_mode() {
  build_dir="$BUILD_ROOT/ghsa_proto_prebuilt_${TASK_NAME}_${MODE}"
  tag="ghsa-proto-${TASK_TAG}-${MODE}"
  register_build_dir "$build_dir"
  register_image_tag "$tag"
  rm -rf "$build_dir"; mkdir -p "$build_dir"
  cp "$TASK/run.sh" "$build_dir/run.sh"

  include_gold_patch="no"
  [ "$MODE" = "gold_with_tests" ] && include_gold_patch="yes"

  {
    echo "FROM $PREBUILT_IMAGE"
    # Neutralize the agent image's entrypoint so 'bash /repo/run.sh' runs directly
    # (matches the from-scratch base, which has no entrypoint).
    echo "ENTRYPOINT []"
    echo "WORKDIR /repo"
    echo "COPY run.sh /repo/run.sh"
    # chmod is best-effort: run.sh is always invoked as `bash /repo/run.sh`, so the
    # exec bit is not required. On base images whose /repo is owned by a non-root
    # user (e.g. uutils rust images) a hard `chmod` fails "Operation not permitted"
    # and aborts the build → false gold_test_failed. Tolerate it.
    echo "RUN chmod +x /repo/run.sh || true"
    if [ -s "$TASK/test_patch.diff" ]; then
      cp "$TASK/test_patch.diff" "$build_dir/test_patch.diff"
      echo "COPY test_patch.diff /tmp/ghsa_test_patch.diff"
      echo "RUN cd /repo && git apply --verbose /tmp/ghsa_test_patch.diff"
      added="$(prebuilt_added_files)"
      if [ -n "$added" ]; then
        echo "RUN set -eu; for f in $added; do [ -e \"/repo/\$f\" ] || { echo GHSA_TEST_PATCH_FILE_MISSING path=\$f >&2; exit 3; }; done"
      fi
    fi
    if [ "$include_gold_patch" = "yes" ] && [ -s "$TASK/patch.diff" ]; then
      cp "$TASK/patch.diff" "$build_dir/patch.diff"
      echo "COPY patch.diff /tmp/ghsa_patch.diff"
      echo "RUN cd /repo && git apply --verbose /tmp/ghsa_patch.diff"
    fi
  } > "$build_dir/Dockerfile.ghsa-prebuilt"

  wait_for_docker_start
  docker_build_image -f "$build_dir/Dockerfile.ghsa-prebuilt" -t "$tag" "$build_dir"
  run_container "$tag"
}

# Prebuilt reuse takes precedence when available; otherwise the existing paths.
if prebuilt_available; then
  run_prebuilt_mode
else
  case "${GHSA_REUSE_BASE_IMAGE:-0}" in
    1|true|yes) run_reused_base_mode ;;
    *) run_full_mode ;;
  esac
fi
