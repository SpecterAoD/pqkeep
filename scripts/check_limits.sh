#!/usr/bin/env bash
# Checks the project rules from docs/SPEC.md and fails with exit 1 on violation:
#     - production files in crates/ at most 300 lines
#     - test files (**/*_tests.rs, crates/*/tests/**) at most 400 lines
#     - no test functions or inline test modules in production files
#     - no binary files in the repository (tracked files only); exception: images under
#       docs/images/ (PNG, JPEG, WebP, at most 500 KB, file signature matching the extension)
# Usage: scripts/check_limits.sh   (from the repo root)
set -euo pipefail

PROD_MAX=300
TEST_MAX=400
fail=0

report() { # report violation
  echo "FEHLER / ERROR: $*" >&2
  fail=1
}

count_lines() { # physical lines
  awk 'END { print NR }' "$1"
}

check_file() { # file, max
  local n
  n=$(count_lines "$1")
  if (( n > $2 )); then
    report "$1: $n Zeilen / lines (max $2)"
  fi
}

while IFS= read -r -d '' f; do
  case "$f" in
    *_tests.rs | crates/*/tests/*)
      check_file "$f" "$TEST_MAX"
      ;;
    *)
      check_file "$f" "$PROD_MAX"
      # Test attributes (#[test], #[tokio::test] …) and inline test modules forbidden.
      if grep -nE '#\[([a-z_]+::)?test\]|mod[[:space:]]+[a-z_]*tests?[[:space:]]*\{' "$f"; then
        report "$f: Tests in Produktionsdatei / tests in production file"
      fi
      ;;
  esac
done < <(find crates -name '*.rs' -print0)

# Binary files: Git detection (i/-text = binary, e.g. NUL bytes) for tracked files.
# Exception only for documentation images (SPEC 5c): path, extension, size and signature must match.
IMAGE_MAX=512000
allowed_image() { # image in docs/images allowed?
  local f="$1" magic
  [[ "$f" =~ ^docs/images/[A-Za-z0-9._-]+\.(png|jpg|jpeg|webp)$ ]] || return 1
  (( $(wc -c < "$f") <= IMAGE_MAX )) || return 1
  magic="$(head -c 12 "$f" | od -An -tx1 | tr -d ' \n')"
  case "${f##*.}" in
    png) [[ "$magic" == 89504e470d0a1a0a* ]] ;;
    jpg|jpeg) [[ "$magic" == ffd8ff* ]] ;;
    webp) [[ "$magic" == 52494646????????57454250 ]] ;;
  esac
}
while IFS= read -r line; do
  file="${line##*$'\t'}"
  if [[ "$file" == docs/images/* ]]; then
    allowed_image "$file" || report "$file: Bild nicht zulässig (PNG/JPEG/WebP, ≤ 500 KB) / image not allowed"
  else
    report "$file: Binärdatei im Repository / binary file in repository"
  fi
done < <(git ls-files --eol | grep -E '^i/-text' || true)

if (( fail )); then
  exit 1
fi
echo "OK: Limits eingehalten / limits respected"
