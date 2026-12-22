"""G5: container & compose hardening (verified statically — no docker on the
dev host; the CI smoke exercises the real thing under dropped capabilities).

- docker-compose.yml: no-new-privileges, cap_drop ALL + explicit NET_ADMIN/
  NET_RAW, read-only rootfs with tmpfs /tmp, healthcheck against the metrics
  port (so the command must expose --metrics-port);
- Dockerfile: iptables + iproute2 baked in (so the CI smoke needs no runtime
  apt and no --privileged), PYTHONDONTWRITEBYTECODE=1 for read-only rootfs;
- CI smoke: runs with dropped caps instead of --privileged, and inserts the
  iptables NFQUEUE rule BEFORE checking /proc (kernel module autoload).
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def test_compose_security_opt_no_new_privileges():
    opts = _compose()["services"]["firewall"].get("security_opt") or []
    assert "no-new-privileges" in opts, "compose must set no-new-privileges"


def test_compose_drops_all_caps_then_adds_only_what_live_mode_needs():
    svc = _compose()["services"]["firewall"]
    assert svc.get("cap_drop") == ["ALL"], "compose must cap_drop: ALL"
    added = set(svc.get("cap_add") or [])
    assert {"NET_ADMIN", "NET_RAW"} <= added, (
        f"compose must re-add NET_ADMIN and NET_RAW, got {added}")
    assert added <= {"NET_ADMIN", "NET_RAW"}, (
        f"compose must not grant extra capabilities, got {added}")


def test_compose_read_only_rootfs_with_tmpfs_tmp():
    svc = _compose()["services"]["firewall"]
    assert svc.get("read_only") is True, "compose must be read_only: true"
    tmpfs = svc.get("tmpfs") or []
    if isinstance(tmpfs, dict):
        tmpfs = list(tmpfs)
    assert "/tmp" in tmpfs, "compose must mount tmpfs on /tmp"


def test_compose_healthcheck_hits_metrics_port():
    svc = _compose()["services"]["firewall"]
    health = svc.get("healthcheck")
    assert health, "compose must define a healthcheck"
    test = health.get("test")
    assert test, "healthcheck.test is required"
    joined = " ".join(test) if isinstance(test, list) else str(test)
    assert "9100" in joined, "healthcheck must probe the metrics port"
    cmd = svc.get("command") or []
    joined_cmd = " ".join(cmd) if isinstance(cmd, list) else str(cmd)
    assert "--metrics-port" in joined_cmd and "9100" in joined_cmd, (
        "compose command must expose --metrics-port 9100 for the healthcheck")


def test_dockerfile_installs_iptables_and_disables_bytecode():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"apt-get install[^&]*\biptables\b", dockerfile), (
        "Dockerfile must install iptables (CI smoke needs it without --privileged)")
    assert re.search(r"apt-get install[^&]*\biproute2\b", dockerfile), (
        "Dockerfile must install iproute2")
    assert "PYTHONDONTWRITEBYTECODE=1" in dockerfile, (
        "Dockerfile must set PYTHONDONTWRITEBYTECODE=1 for read-only rootfs")


def test_ci_smoke_drops_privileges_instead_of_privileged():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert not re.search(r"docker run[^\n]*--privileged", ci), (
        "CI smoke must not use --privileged")
    assert "--cap-drop ALL" in ci, "CI smoke must cap_drop ALL"
    assert "no-new-privileges" in ci, "CI smoke must set no-new-privileges"


def test_ci_smoke_autoload_order_iptables_before_proc_check():
    """Inserting the NFQUEUE rule must precede the /proc availability check so
    the kernel autoloads xt_NFQUEUE (and its nfnetlink_queue dependency)."""
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    insert = ci.find("iptables -A SPI_SMOKE -j NFQUEUE")
    check = ci.find("/proc/net/netfilter/nfnetlink_queue")
    assert insert != -1 and check != -1, "smoke must insert the rule and check /proc"
    assert insert < check, (
        "iptables NFQUEUE insert must come BEFORE the /proc check (kernel autoload)")
