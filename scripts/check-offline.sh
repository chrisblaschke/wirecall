#!/bin/sh
# Runs inside `unshare -rn` (or Docker --network=none) from the repository
# root. Proves that every local command and every command's first example
# with --dry-run works with no network and, when strace is available, never
# calls connect() or send*().
set -eu
binary=${1:?Pass the path to the Linux wirecall binary}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# /proc/net/dev reflects the current network namespace, unlike the host sysfs mount.
awk 'NR > 2 && $1 != "lo:" {exit 1} $1 == "lo:" {seen=1} END {if (!seen) exit 1}' /proc/net/dev || {
  echo 'Expected only the loopback interface.' >&2
  exit 1
}
command -v jq >/dev/null || { echo 'jq is required to read wirecall commands --json.' >&2; exit 1; }

trace=false
if command -v strace >/dev/null && strace -qq -o "$tmp/probe" true 2>/dev/null; then
  trace=true
else
  echo 'SKIPPED syscall tracing (strace unavailable or blocked). Checking offline operation only.'
fi

offline() {
  echo "  wirecall $*"
  set -- "$binary" "$@"
  if [ "$trace" = true ]; then
    rm -f "$tmp/trace"
    set -- strace -f -qq -s 0 -e signal=none -e trace=connect,sendto,sendmsg,sendmmsg -o "$tmp/trace" "$@"
  fi
  env -i PATH="$PATH" HOME="$tmp" "$@" </dev/null >"$tmp/output" 2>"$tmp/stderr" || {
    cat "$tmp/output" "$tmp/stderr" >&2
    exit 1
  }
  # strace may log "???( <detached ...>" for threads exiting with the process.
  if [ -f "$tmp/trace" ] && grep -E '(connect|sendto|sendmsg|sendmmsg)\(' "$tmp/trace" >&2; then
    echo 'Unexpected connect or send syscall (above).' >&2
    exit 1
  fi
}

offline version
offline commands --json
jq -r '.[] | .examples[0].cli' "$tmp/output" >"$tmp/examples"
[ -s "$tmp/examples" ] || { echo 'No command examples found.' >&2; exit 1; }
offline verify --origins
offline verify --self
offline audit-skill ./integrations --recursive --fail-on low

count=0
while IFS= read -r line; do
  # Examples are compiled-in EngineSpec data; eval only splits their quoting.
  eval "set -- ${line#wirecall }"
  offline "$@" --dry-run --json
  jq -e '[.. | .network_requests_made? // empty] | length > 0 and all(. == 0)' "$tmp/output" >/dev/null || {
    echo "Dry run reported network use: $line" >&2
    exit 1
  }
  count=$((count + 1))
done <"$tmp/examples"
echo "  $count command examples planned offline"
