#!/usr/bin/env bash
# End-to-end test: run sshan against a real, unprivileged OpenSSH sshd.
#
# Usage: tests/e2e.sh [path/to/sshan]   (default: target/debug/sshan)
# Needs: sshd (openssh-server) and ssh-keygen. No root required.
set -euo pipefail

BIN=$(realpath "${1:-target/debug/sshan}")
SSHD=${SSHD:-$(command -v sshd || echo /usr/sbin/sshd)}
PORT=${E2E_PORT:-22022}
DEAD_PORT=${E2E_DEAD_PORT:-22023}
ME=$(id -un)
W=$(mktemp -d)
SERVER="127.0.0.1:$PORT"

cleanup() {
    [[ -f $W/sshd.pid ]] && kill "$(cat "$W/sshd.pid")" 2>/dev/null || true
    rm -rf "$W"
}
trap cleanup EXIT

failures=0
pass() { echo "  ok   $1"; }
fail() {
    echo "  FAIL $1"
    failures=$((failures + 1))
}

# expect_eq NAME EXPECTED ACTUAL
expect_eq() {
    if [[ $2 == "$3" ]]; then
        pass "$1"
    else
        fail "$1"
        diff <(echo "$2") <(echo "$3") | sed 's/^/       /' || true
    fi
}

# run_sshan OUTVAR ARGS...: CSV output in $W/out.csv, stderr in $W/err.txt, exit code in OUTVAR
run_sshan() {
    local -n code=$1
    shift
    set +e
    "$BIN" -f csv "$@" >"$W/out.csv" 2>"$W/err.txt"
    code=$?
    set -e
}

# user,comment,status rows of the last run, sorted
rows() { tail -n +2 "$W/out.csv" | cut -d, -f2,5,6 | sort; }

echo "== setup in $W"
cd "$W"
ssh-keygen -q -t ecdsa -b 256 -N '' -C p256 -f k_p256
ssh-keygen -q -t ed25519 -N '' -C ed -f k_ed
ssh-keygen -q -t rsa -b 2048 -N '' -C rsa -f k_rsa
for i in $(seq 1 10); do ssh-keygen -q -t ecdsa -b 256 -N '' -C "many$i" -f "many_$i"; done
ssh-keygen -q -t ecdsa -b 256 -N '' -f hostkey

cat k_p256.pub k_rsa.pub many_7.pub >authorized_keys
chmod 600 authorized_keys

cat >sshd_config <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/hostkey
PidFile $W/sshd.pid
AuthorizedKeysFile $W/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
MaxAuthTries 3
LogLevel VERBOSE
EOF
# OpenSSH >= 9.8 penalizes failed logins per source; keep the test fast and deterministic.
if "$SSHD" -t -f sshd_config -o PerSourcePenalties=no 2>/dev/null; then
    echo "PerSourcePenalties no" >>sshd_config
fi
"$SSHD" -t -f sshd_config
"$SSHD" -f sshd_config -E "$W/sshd.log"
for _ in $(seq 50); do
    [[ -s sshd.pid ]] && break
    sleep 0.1
done
[[ -s sshd.pid ]] || { echo "sshd did not start"; cat "$W/sshd.log"; exit 1; }
echo "sshd: $("$SSHD" -V 2>&1 | head -1) on port $PORT"

{ echo "# keys under test"; echo "no-pty $(cat k_p256.pub)"; cat k_ed.pub k_rsa.pub; } >keys

echo "== accepted / rejected per user"
run_sshan rc -u "$ME,ghostuser" -k keys -s "$SERVER"
expect_eq "exit code 1 when a key is accepted" 1 "$rc"
expect_eq "results" "$(sort <<EOF
$ME,p256,ACCEPTED
$ME,ed,REJECTED
$ME,rsa,ACCEPTED
ghostuser,p256,REJECTED
ghostuser,ed,REJECTED
ghostuser,rsa,REJECTED
EOF
)" "$(rows)"
expect_eq "host key reported" "ecdsa-sha2-nistp256" "$(tail -n +2 out.csv | cut -d, -f8 | sort -u)"

echo "== keys from stdin, nothing accepted"
set +e
"$BIN" -f csv -u "$ME" -k - -s "$SERVER" <k_ed.pub >out.csv 2>err.txt
rc=$?
set -e
expect_eq "exit code 0" 0 "$rc"
expect_eq "results" "$ME,ed,REJECTED" "$(rows)"

echo "== unreachable server"
run_sshan rc -u "$ME" -k k_ed.pub -s "127.0.0.1:$DEAD_PORT"
expect_eq "exit code 3" 3 "$rc"
expect_eq "status" "ERROR" "$(tail -n +2 out.csv | cut -d, -f6)"

echo "== more keys than MaxAuthTries (reconnects)"
cat many_*.pub >many
run_sshan rc -u "$ME" -k many -s "$SERVER" --probes-per-conn 5
expect_eq "exit code 1" 1 "$rc"
expect_eq "statuses" "$(printf '%s\n' "1 ACCEPTED" "9 REJECTED")" \
    "$(tail -n +2 out.csv | cut -d, -f6 | sort | uniq -c | awk '{print $1, $2}')"
expect_eq "the right key accepted" "many7" "$(grep ACCEPTED out.csv | cut -d, -f5)"

echo "== --server and --servers-file combined, duplicates removed"
echo "$SERVER" >servers
run_sshan rc -u "$ME" -k k_p256.pub -s "$SERVER" -S servers
expect_eq "one probe" "$ME,p256,ACCEPTED" "$(rows)"

echo "== strict host key checking"
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 hostkey.pub)" >known_good
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 k_p256.pub)" >known_bad
run_sshan rc -u "$ME" -k k_p256.pub -s "$SERVER" --strict-host-keys --known-hosts known_good
expect_eq "known host accepted" "$ME,p256,ACCEPTED" "$(rows)"
run_sshan rc -u "$ME" -k k_p256.pub -s "$SERVER" --strict-host-keys --known-hosts known_bad
expect_eq "changed host key refused" "ERROR" "$(tail -n +2 out.csv | cut -d, -f6)"
if grep -q "HOST KEY CHANGED" out.csv; then pass "changed host key reported"; else fail "changed host key reported"; fi

echo "== usage errors"
run_sshan rc -k keys -s "$SERVER"
expect_eq "missing --user exits 2" 2 "$rc"
run_sshan rc -u "$ME" -k - -s "$SERVER" </dev/null
expect_eq "empty keys exits 2" 2 "$rc"

if ((failures)); then
    echo "== $failures check(s) failed; sshd log:"
    tail -n 50 "$W/sshd.log"
    exit 1
fi
echo "== all checks passed"
