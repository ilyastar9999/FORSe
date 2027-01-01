#!/usr/bin/env bash
# FORSe real-corpus integration regression suite.
#
# Usage: tests/run_real.sh [--update]
#   --update : refresh the "metrics" block in tests/snapshots/*.json after each
#              scenario (does NOT touch expected checks).
#
# Data source: /srv/forse-corpus (NOT in git). Every scenario writes its case
# to /tmp/forse-real-tests/<scenario>.forse/ and appends "<scenario> done" to
# /tmp/forse-real-tests/progress.log. Already-finished scenarios are skipped
# (resume support), but their snapshot check is always re-run at the end.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$TESTS_DIR")"
WORK=/tmp/forse-real-tests
CORPUS=/srv/forse-corpus/data
UPDATE=0
[ "${1:-}" = "--update" ] && UPDATE=1

mkdir -p "$WORK" "$TESTS_DIR/snapshots"
export PATH="$HOME/.blood/bin:$PATH"
export PYTHONIOENCODING=utf-8

log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$WORK/progress.log"; }
done_p() { grep -qs "^$1 done" "$WORK/progress.log"; }
mark_done() { echo "$1 done $(date +%H:%M:%S)" >> "$WORK/progress.log"; }

log "=== building forse binary ==="
blood build forse.cli.main -o /tmp/forse >"$WORK/build.log" 2>&1 || {
    cat "$WORK/build.log"; echo "BUILD FAILED"; exit 1; }
log "build ok: /tmp/forse"

PASS_LIST=()

# ---------------------------------------------------------------- szechuan-mem
scenario_mem() {
    local case="$WORK/szechuan-mem.forse"
    /tmp/forse new "$case" >/dev/null
    /tmp/forse mem "$case" "$CORPUS/szechuan/unpacked/citadeldc01.mem" >"$WORK/szechuan-mem.mem.log" 2>&1
    /tmp/forse mem-vad "$case" "$CORPUS/szechuan/unpacked/citadeldc01.mem" >"$WORK/szechuan-mem.vad.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/szechuan-mem.vad.log" 2>&1
}
# ---------------------------------------------------------------- szechuan-e01
scenario_e01() {
    local case="$WORK/szechuan-e01.forse"
    /tmp/forse new "$case" >/dev/null
    /tmp/forse add "$case" "$CORPUS/szechuan/unpacked/E01-DC01/20200918_0347_CDrive.E01" --host DC01 >"$WORK/szechuan-e01.add.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/szechuan-e01.add.log" 2>&1
    /tmp/forse rules "$case" >>"$WORK/szechuan-e01.add.log" 2>&1 || true
}
# ---------------------------------------------------------------- sigma-oracle
scenario_sigma() {
    local case="$WORK/sigma-oracle.forse"
    local S="$CORPUS/git/EVTX-ATTACK-SAMPLES"
    /tmp/forse new "$case" >/dev/null
    /tmp/forse add "$case" \
        "$S/Discovery/discovery_bloodhound.evtx" \
        "$S/Persistence/Network_Service_Guest_added_to_admins_4732.evtx" \
        "$S/Defense Evasion/DE_1102_security_log_cleared.evtx" \
        "$S/Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx" \
        "$S/Privilege Escalation/4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx" \
        "$S/Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx" \
        "$S/Command and Control/DE_RDP_Tunneling_4624.evtx" \
        --host EVTX-SAMPLES >"$WORK/sigma-oracle.add.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/sigma-oracle.add.log" 2>&1
    /tmp/forse rules "$case" >>"$WORK/sigma-oracle.add.log" 2>&1
}
# ---------------------------------------------------------------- linux-ext4
scenario_linux() {
    local case="$WORK/linux-ext4.forse"
    local img="$WORK/linux-ext4.img"
    local tmpd="$WORK/linux-fs"
    rm -rf "$tmpd"; mkdir -p "$tmpd/var/log" "$tmpd/etc"
    cat > "$tmpd/var/log/auth.log" <<'EOF'
Jan 10 03:11:22 srv01 sshd[1234]: Failed password for root from 10.0.0.11 port 50022 ssh2
Jan 10 03:11:25 srv01 sshd[1234]: Failed password for root from 10.0.0.11 port 50023 ssh2
Jan 10 03:11:28 srv01 sshd[1235]: Failed password for root from 10.0.0.11 port 50024 ssh2
Jan 10 03:11:31 srv01 sshd[1235]: Failed password for admin from 10.0.0.11 port 50025 ssh2
Jan 10 03:11:34 srv01 sshd[1236]: Failed password for admin from 10.0.0.11 port 50026 ssh2
Jan 10 03:12:02 srv01 sshd[1237]: Accepted password for root from 10.0.0.99 port 50030 ssh2
EOF
    cat > "$tmpd/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
toor:x:0:0:backdoor root alias:/root:/bin/bash
EOF
    dd if=/dev/zero of="$img" bs=1M count=48 status=none
    mkfs.ext4 -q -F "$img"
    debugfs -w -f - "$img" >/dev/null 2>&1 <<EOF
mkdir /var
mkdir /var/log
write $tmpd/var/log/auth.log /var/log/auth.log
mkdir /etc
write $tmpd/etc/passwd /etc/passwd
EOF
    /tmp/forse new "$case" >/dev/null
    /tmp/forse add "$case" "$img" --host linux-box >"$WORK/linux-ext4.add.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/linux-ext4.add.log" 2>&1
}
# ---------------------------------------------------------------- pcap
scenario_pcap() {
    local case="$WORK/pcap-case001.forse"
    /tmp/forse new "$case" >/dev/null
    /tmp/forse add "$case" "$CORPUS/szechuan/unpacked/case001.pcap" --host DC01 >"$WORK/pcap-case001.add.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/pcap-case001.add.log" 2>&1
}
# ---------------------------------------------------------------- dc-ntfs
scenario_dcntfs() {
    local case="$WORK/dc-ntfs.forse"
    /tmp/forse new "$case" >/dev/null
    /tmp/forse add "$case" "$CORPUS/dc/ntfs1-gen2.E01" --host DC1 >"$WORK/dc-ntfs.add.log" 2>&1
    /tmp/forse analyze "$case" >>"$WORK/dc-ntfs.add.log" 2>&1
}

SCENARIOS=(szechuan-mem szechuan-e01 sigma-oracle linux-ext4 pcap-case001 dc-ntfs)
declare -A RUN_FN=( [szechuan-mem]=scenario_mem [szechuan-e01]=scenario_e01 \
    [sigma-oracle]=scenario_sigma [linux-ext4]=scenario_linux \
    [pcap-case001]=scenario_pcap [dc-ntfs]=scenario_dcntfs )
declare -A SNAP=( [szechuan-mem]=mem.json [szechuan-e01]=e01.json \
    [sigma-oracle]=sigma.json [linux-ext4]=linux.json \
    [pcap-case001]=pcap.json [dc-ntfs]=dcntfs.json )

# ---- work phase (resume-aware) ----
for s in "${SCENARIOS[@]}"; do
    if done_p "$s"; then
        log "=== skip $s (done) ==="
        continue
    fi
    log "=== scenario $s: start ==="
    if "${RUN_FN[$s]}"; then
        mark_done "$s"
        log "=== scenario $s: done ==="
    else
        log "=== scenario $s: WORK FAILED (see $WORK/$s*.log) ==="
        FAIL_LIST+=("$s")
    fi
done

# ---- check phase (always) ----
log "=== checks ==="
for s in "${SCENARIOS[@]}"; do
    snap="$TESTS_DIR/snapshots/${SNAP[$s]}"
    if ! done_p "$s"; then
        log "[FAIL] $s : work not completed"
        FAIL_LIST+=("$s-check")
        continue
    fi
    if [ "$UPDATE" = "1" ]; then
        python3 "$TESTS_DIR/check.py" update --scenario "$s" --case "$WORK/$s.forse" --snapshot "$snap"
    fi
    echo "--- $s ---"
    if python3 "$TESTS_DIR/check.py" check --scenario "$s" --case "$WORK/$s.forse" --snapshot "$snap"; then
        log "[PASS] $s"
        PASS_LIST+=("$s")
    else
        log "[FAIL] $s"
        FAIL_LIST+=("$s")
    fi
done

# ---- summary ----
echo
echo "================ SUMMARY ================"
rc=0
for s in "${SCENARIOS[@]}"; do
    if printf '%s\n' "${PASS_LIST[@]:-}" | grep -qs "^$s$"; then
        echo "PASS  $s"
    else
        echo "FAIL  $s"
        rc=1
    fi
done
if [ "$rc" -ne 0 ]; then
    log "SUITE FAILED: ${FAIL_LIST[*]}"
    exit 1
fi
log "SUITE PASSED (${#PASS_LIST[@]}/${#SCENARIOS[@]} scenarios)"
exit 0
