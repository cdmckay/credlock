#!/usr/bin/env bash
# Checks that a Mac build of credlock is signed with the hardened runtime and
# no entitlements beyond cmd/credlock/credlock.entitlements, then that macOS
# really refuses a library injected through DYLD_INSERT_LIBRARIES, which it
# loads into the same binary signed without the hardened runtime.
#
#   scripts/check-hardened.sh result/bin/credlock
set -euo pipefail

bin=${1:?usage: scripts/check-hardened.sh path/to/credlock}
root=$(cd "$(dirname "$0")/.." && pwd)

codesign --verify --strict "$bin"
info=$(codesign --display --verbose "$bin" 2>&1)
if ! grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info"; then
  echo "$bin is not signed with the hardened runtime:" >&2
  echo "$info" >&2
  exit 1
fi

# Exactly the entitlements in the repository: one more, such as
# allow-dyld-environment-variables or get-task-allow, would undo the point.
want=$(plutil -convert json -o - "$root/cmd/credlock/credlock.entitlements")
got=$(codesign --display --entitlements - --xml "$bin" 2>/dev/null | plutil -convert json -o - -)
if [ "$got" != "$want" ]; then
  echo "$bin has entitlements $got, not $want" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/inject.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void mark(void) {
  const char *p = getenv("CREDLOCK_INJECTED");
  FILE *f = p ? fopen(p, "w") : NULL;
  if (f) fclose(f);
}
EOF
cc -dynamiclib -o "$tmp/inject.dylib" "$tmp/inject.c"

# injected BINARY says whether the library loaded into BINARY as it started.
injected() {
  rm -f "$tmp/marker"
  CREDLOCK_INJECTED="$tmp/marker" DYLD_INSERT_LIBRARIES="$tmp/inject.dylib" \
    "$1" --version >/dev/null 2>&1 || true
  [ -e "$tmp/marker" ]
}

# The control: the same binary, signed ad hoc without the hardened runtime,
# must take the library, or this check proves nothing.
cp "$bin" "$tmp/unhardened"
chmod u+w "$tmp/unhardened"
codesign --force --sign - "$tmp/unhardened" 2>/dev/null
if ! injected "$tmp/unhardened"; then
  echo "the control failed: the library didn't load into an unhardened copy either" >&2
  exit 1
fi
if injected "$bin"; then
  echo "$bin loaded a library from DYLD_INSERT_LIBRARIES" >&2
  exit 1
fi
echo "$bin: hardened runtime, and an injected library is refused"
