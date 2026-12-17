#!/usr/bin/env bash
# Provable ZDR suite: every check here can be rerun by anyone from a clean
# checkout. Checks are invoked by name through check().
# shellcheck disable=SC2329
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo 'Usage: scripts/prove-zdr.sh [--sudo-unshare] [--live]' >&2
  echo '  --sudo-unshare  run the offline check with sudo unshare -n (hosted CI)' >&2
  echo '  --live          also prove trace completeness against the real network (needs strace)' >&2
  exit 1
}
namespace_mode='' live=false
for arg in "$@"; do
  case $arg in
    --sudo-unshare) namespace_mode=sudo ;;
    --live) live=true ;;
    *) usage ;;
  esac
done

echo 'Provable ZDR Verification Suite'
if command -v go >/dev/null && go version >/dev/null 2>&1; then
  golang=(go)
elif command -v mise >/dev/null && mise x go@1.26.11 -- go version >/dev/null 2>&1; then
  golang=(mise x go@1.26.11 -- go)
else
  echo 'Install Go 1.26.11 or make it available through mise.' >&2
  exit 1
fi
"${golang[@]}" version
export GOWORK=off GOPROXY=off CGO_ENABLED=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/first" "$tmp/second"
binary="$tmp/first/wirecall"
module=$(awk '$1 == "module" {print $2; exit}' go.mod)

digest() {
  if command -v sha256sum >/dev/null; then
    sha256sum < "$1"
  else
    shasum -a 256 < "$1"
  fi | awk '{print $1}'
}

no_dependencies() {
  awk '/^[[:space:]]*(require|replace|tool|godebug)([[:space:](]|$)/ {
    print "go.mod line " NR ": " $1 " directive"; bad=1 } END {exit bad}' go.mod
  [[ ! -e go.work && ! -e vendor && ! -s go.sum ]] || { echo 'go.work, vendor/ or go.sum present' >&2; return 1; }
  # Every package the binary links is either the standard library or this module.
  "${golang[@]}" list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./cmd/wirecall |
    awk -v m="$module" 'NF && $0 != m && index($0, m "/") != 1 {print "external package: " $0; bad=1} END {exit bad}'
  scanned_dirs
}

# Every non-standard package the build compiles must sit where the AST audit
# (internal/zdrverify) actually reads it: inside this checkout, reached
# without a symlink, and not under a directory name it skips (".*", "_*",
# testdata, vendor). An import path under the module prefix is not enough:
# node_modules, symlinked and underscore directories all build.
scanned_dirs() {
  local modroot root dir real rel bad=0
  modroot=$("${golang[@]}" list -m -f '{{.Dir}}')
  root=$(pwd -P)
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    real=$(cd "$dir" && pwd -P)
    case $dir in
      "$modroot") rel='' ;;
      "$modroot"/*) rel=${dir#"$modroot"} ;;
      *) echo "package outside the repository: $dir"; bad=1; continue ;;
    esac
    if [[ $real != "$root$rel" ]]; then
      echo "package reached through a symlink: .$rel -> $real"
      bad=1
    fi
    case "$rel/" in
      */.*|*/_*|*/testdata/*|*/vendor/*) echo "package in a directory the AST audit skips: .$rel"; bad=1 ;;
    esac
  done < <("${golang[@]}" list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' ./...)
  return "$bad"
}

static_audit() {
  echo 'AST rules R1-R12 over every non-test .go file, all GOOS (internal/zdrverify).'
  "${golang[@]}" test -count=1 -v -run '^TestVerifyRepo$' ./internal/zdrverify | tee "$tmp/static"
  grep -q '^--- PASS: TestVerifyRepo ' "$tmp/static"
}

transport_policy() {
  echo 'Destination classes, SSRF, redirects, caps, credentials pinning and SMTP verbs.'
  "${golang[@]}" test -count=1 ./internal/transport/... ./internal/zdrverify/... ./internal/app/...
}

rebuild() {
  for dir in first second; do
    # Recompile from scratch on the second pass, even on a warm developer machine.
    if [[ $dir == second ]]; then export GOCACHE="$tmp/cache"; fi
    "${golang[@]}" build -trimpath -buildvcs=false -ldflags="-s -w" -o "$tmp/$dir/wirecall" ./cmd/wirecall
    digest "$tmp/$dir/wirecall" > "$tmp/$dir.sha256"
  done
  grep -Eq '^[0-9a-f]{64}$' "$tmp/first.sha256"
  diff -u "$tmp/first.sha256" "$tmp/second.sha256"
  cp "$tmp/first.sha256" "$tmp/reproduced"
}

namespace() {
  [[ -x $binary ]] || { echo 'build check failed; no binary' >&2; return 1; }
  if [[ $namespace_mode == sudo ]]; then
    sudo unshare -n sh scripts/check-offline.sh "$binary"
    return
  fi
  # Hosted Ubuntu runners can restrict unprivileged user namespaces.
  if [[ $(uname -s) != Linux ]] || ! command -v unshare >/dev/null || ! unshare -rn true 2>/dev/null; then
    cat <<'DOCKER'
SKIPPED (unshare -rn unavailable). Run these checks in Docker from the repository root:
docker run --rm --network=none -v "$PWD:/src:ro" -w /src golang:1.26.11 sh -ec 'apt-get install -y jq >/dev/null 2>&1 || true; CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /tmp/wirecall ./cmd/wirecall && sh scripts/check-offline.sh /tmp/wirecall'
DOCKER
    return 77
  fi
  unshare -rn sh scripts/check-offline.sh "$binary"
}

origin_ledger() {
  [[ -f docs/ORIGINS.lock ]] || { echo 'docs/ORIGINS.lock is missing' >&2; return 1; }
  "$binary" verify --origins | grep -E '^https?://' | sort -u > "$tmp/origins.now"
  grep -E '^https?://' docs/ORIGINS.lock | sort -u > "$tmp/origins.lock"
  diff -u "$tmp/origins.lock" "$tmp/origins.now" || {
    echo 'Fixed origins changed: regenerate docs/ORIGINS.lock with "wirecall verify --origins" and review the diff.' >&2
    return 1
  }
  echo "  $(wc -l < "$tmp/origins.now") fixed origins match docs/ORIGINS.lock"
}

audit_skills() {
  local dir
  for dir in integrations skills; do
    [[ -d $dir ]] || { echo "$dir/ is missing" >&2; return 1; }
    "$binary" audit-skill "./$dir" --recursive --fail-on low
  done
  if [[ -d packaging ]]; then "$binary" audit-skill ./packaging --recursive --fail-on low; fi
}

# Every destination the process sends bytes to (any write or send on a TCP
# or UDP socket, per strace -yy) or opens a TCP connection to must appear in
# its own --trace-net trace: HTTP and SMTP by IP and port, nameservers as
# resolver events. A UDP connect alone sends nothing; Go's resolver uses it
# to pick source addresses (RFC 6724), so it is not counted.
trace_complete() {
  if ! command -v strace >/dev/null || ! command -v jq >/dev/null; then echo 'needs strace and jq' >&2; return 1; fi
  local cmd=(web scrape https://example.com) log=$tmp/live.strace
  strace -f -qq -yy -e signal=none -e trace=connect,sendto,sendmsg,sendmmsg,write -o "$log" \
    "$binary" "${cmd[@]}" --trace-net --json > "$tmp/live.json" 2> "$tmp/live.err" || {
    cat "$tmp/live.err" >&2
    return 1
  }
  jq -r '.network.trace[] | select(.kind == "http" or .kind == "smtp" or .kind == "resolver") | select(.ip != null and .ip != "")
    | "\(.ip) \(if .kind == "resolver" then 53 else .port end)"' "$tmp/live.json" | sort -u > "$tmp/traced"
  {
    sed -nE 's/.*connect\([0-9]+<TCP(v6)?:.*sin6?_port=htons\(([0-9]+)\).*(inet_addr\("|inet_pton\(AF_INET6, ")([^"]+)".*/\4 \2/p' "$log"
    sed -nE 's/.*(write|sendto|sendmsg|sendmmsg)\([0-9]+<(TCP|UDP)(v6)?:\[[^]]*->\[?([0-9a-fA-F.:]+)\]?:([0-9]+)\]>.*/\4 \5/p' "$log"
  } | sort -u > "$tmp/egress"
  [[ -s $tmp/egress ]] || { echo 'strace saw no egress; is the network up?' >&2; return 1; }
  if comm -23 "$tmp/egress" "$tmp/traced" | grep .; then
    echo 'the destinations above received bytes but are missing from --trace-net' >&2
    return 1
  fi
  echo "  $(wc -l < "$tmp/egress") destinations reached, all traced"
}

# Run each check with errexit active, even when collecting multiple failures.
failed=0
summary=()
check() {
  printf '\n[%s] %s\n' "$1" "$2"
  set +e
  (set -e; "$3")
  status=$?
  set -e
  case $status in
    0)  result=PASS ;;
    77) result=SKIP ;;
    *)  result=FAIL; failed=1 ;;
  esac
  summary+=("  $result   $1  $2")
}

check 1 'Zero dependencies (go.mod, go.sum, linked packages, scanned dirs)' no_dependencies
check 2 'Static AST audit, rules R1-R12' static_audit
check 3 'Transport policy tests' transport_policy
check 4 'Bit-for-bit reproducible static build' rebuild
check 5 'Every command plans offline in a no-network namespace' namespace
check 6 'Origin ledger matches docs/ORIGINS.lock' origin_ledger
check 7 'Integrations and skills self-audit' audit_skills
if [[ $live == true ]]; then
  check 8 'Live trace completeness (strace vs --trace-net)' trace_complete
fi

printf '\n  Result #  Check\n'
printf '%s\n' "${summary[@]}"
if [[ -f $tmp/reproduced ]]; then
  printf 'Binary SHA-256  %s\n' "$(cat "$tmp/reproduced")"
fi
exit "$failed"
