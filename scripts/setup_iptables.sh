#!/usr/bin/env bash
# Attach/remove a test NFQUEUE rule. Run as root only in a disposable test host.
#
# Safety (part 3):
#   --apply [--rollback-after SECONDS]  install rules with an auto-rollback timer
#                                       (default 120s) that restores iptables
#                                       unless confirmed with --confirm
#   --queue-bypass                     add --queue-bypass to the NFQUEUE target so
#                                       the kernel ACCEPTs packets when the firewall
#                                       process is not listening (otherwise: DROP)
#   DRYRUN=1                           print the iptables commands instead of
#                                       executing them (used by the test suite)
set -euo pipefail
QUEUE="${QUEUE:-0}"
CHAIN="SPI_FIREWALL_TEST"
QUEUE_BYPASS="${QUEUE_BYPASS:-0}"
ROLLBACK_PID_FILE="${ROLLBACK_PID_FILE:-/tmp/spi-firewall-rollback.pid}"
ROLLBACK_AFTER=120
ACTION=""
DRYRUN="${DRYRUN:-0}"

usage() {
  cat >&2 <<'U'
Usage: setup_iptables.sh [--apply] [--rollback-after SECONDS] [--queue-bypass] [--connmark] [--confirm]
       setup_iptables.sh {setup|teardown|confirm} [queue-number]
  setup                install NFQUEUE rules (no timer)
  teardown             remove the rules and cancel any pending rollback
  --apply              install rules with an auto-rollback timer (default 120s)
  --rollback-after N   auto-rollback delay in seconds for --apply (0 = never)
  --confirm            keep the applied rules: cancel the pending auto-rollback
  --queue-bypass       pass --queue-bypass to NFQUEUE (kernel ACCEPTs when the
                       firewall process is gone; without it packets are DROPPED)
  --connmark           B5 prototype: install a connmark-bypass rule BEFORE the
                       queue (ct mark 0x53500001 -> ACCEPT). The lab mini-fw
                       stamps ACCEPTed packets via the NFQUEUE verdict mark
                       (NetfilterQueue.set_mark); the nft post-hook written by
                       lab/b5_deployment_bench.py copies meta mark -> ct mark,
                       so only the FIRST packet of a validated flow queues.
Env: QUEUE (default 0), QUEUE_BYPASS=1, ROLLBACK_PID_FILE, DRYRUN=1
U
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) ACTION="apply"; shift ;;
    --rollback-after) ROLLBACK_AFTER="${2:?--rollback-after needs a number}"; shift 2 ;;
    --queue-bypass) QUEUE_BYPASS=1; shift ;;
    --connmark) CONNMARK=1; shift ;;
    --confirm) ACTION="confirm"; shift ;;
    setup|teardown|confirm) ACTION="$1"; shift ;;
    -h|--help|help) usage ;;
    [0-9]*) QUEUE="$1"; shift ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done
[[ -n "$ACTION" ]] || usage
[[ "$ROLLBACK_AFTER" =~ ^[0-9]+$ ]] || { echo "--rollback-after needs a non-negative integer" >&2; exit 2; }

BYPASS_FLAG=""
[[ "$QUEUE_BYPASS" == "1" ]] && BYPASS_FLAG=" --queue-bypass"
CONNMARK="${CONNMARK:-0}"
CONNMARK_VALUE="0x53500001"   # SPI-validated flow marker (B5 prototype)

install_rules() {
  if [[ "$DRYRUN" == "1" ]]; then
    echo "DRYRUN: iptables -N $CHAIN"
    echo "DRYRUN: iptables -I INPUT 1 -j $CHAIN"
    echo "DRYRUN: iptables -I FORWARD 1 -j $CHAIN"
    echo "DRYRUN: iptables -A $CHAIN -j NFQUEUE --queue-num $QUEUE$BYPASS_FLAG"
    return 0
  fi
  iptables -N "$CHAIN" 2>/dev/null || true
  iptables -C INPUT -j "$CHAIN" 2>/dev/null || iptables -I INPUT 1 -j "$CHAIN"
  iptables -C FORWARD -j "$CHAIN" 2>/dev/null || iptables -I FORWARD 1 -j "$CHAIN"
  if [[ "$CONNMARK" == "1" ]]; then
    local bypass_args=(-m connmark --mark "$CONNMARK_VALUE" -j ACCEPT)
    iptables -C "$CHAIN" "${bypass_args[@]}" 2>/dev/null \
      || iptables -A "$CHAIN" "${bypass_args[@]}"
  fi
  local args=(-j NFQUEUE --queue-num "$QUEUE")
  [[ "$QUEUE_BYPASS" == "1" ]] && args+=(--queue-bypass)
  iptables -C "$CHAIN" "${args[@]}" 2>/dev/null || iptables -A "$CHAIN" "${args[@]}"
}

remove_rules() {
  if [[ "$DRYRUN" == "1" ]]; then
    echo "DRYRUN: iptables -D INPUT -j $CHAIN"
    echo "DRYRUN: iptables -D FORWARD -j $CHAIN"
    echo "DRYRUN: iptables -F $CHAIN"
    echo "DRYRUN: iptables -X $CHAIN"
    return 0
  fi
  iptables -D INPUT -j "$CHAIN" 2>/dev/null || true
  iptables -D FORWARD -j "$CHAIN" 2>/dev/null || true
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true
}

cancel_rollback() {
  if [[ -f "$ROLLBACK_PID_FILE" ]]; then
    local pid
    pid="$(cat "$ROLLBACK_PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]]; then
      pkill -P "$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$ROLLBACK_PID_FILE"
    return 0
  fi
  return 1
}

case "$ACTION" in
  setup)
    command -v iptables >/dev/null || [[ "$DRYRUN" == "1" ]] || { echo "iptables is required" >&2; exit 1; }
    install_rules
    echo "Queued INPUT/FORWARD traffic on NFQUEUE $QUEUE. Ctrl-C firewall, then run teardown." ;;
  apply)
    command -v iptables >/dev/null || [[ "$DRYRUN" == "1" ]] || { echo "iptables is required" >&2; exit 1; }
    cancel_rollback || true
    install_rules
    if [[ "$ROLLBACK_AFTER" -gt 0 ]]; then
      (
        sleep "$ROLLBACK_AFTER"
        remove_rules
        rm -f "$ROLLBACK_PID_FILE"
      ) >/dev/null 2>&1 &
      disown 2>/dev/null || true
      echo "$!" > "$ROLLBACK_PID_FILE"
      echo "Rules applied. Auto-rollback in ${ROLLBACK_AFTER}s restores iptables unless you run: $0 --confirm"
    else
      echo "Rules applied. No auto-rollback (--rollback-after 0)."
    fi ;;
  confirm)
    if cancel_rollback; then
      echo "Auto-rollback cancelled; rules stay in place."
    else
      echo "No pending rollback to confirm." >&2
      exit 1
    fi ;;
  teardown)
    cancel_rollback || true
    remove_rules
    echo "Test NFQUEUE rules removed." ;;
  *) usage ;;
esac
