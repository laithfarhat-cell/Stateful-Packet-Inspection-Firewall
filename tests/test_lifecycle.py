"""G1: privilege separation after privileged setup, graceful signal shutdown.

drop_privileges() is injectable (geteuid/pwd/os calls as parameters via module
monkeypatching in tests) so the root-only path is unit-tested everywhere; the
signal path is verified end to end with a real subprocess on POSIX.
"""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from core.lifecycle import drop_privileges, install_exit_handlers

REPO = Path(__file__).resolve().parents[1]


def test_disabled_path_never_touches_posix_apis(monkeypatch):
    """Windows has no os.setgroups/setuid/geteuid: the disabled path must
    return before resolving ANY POSIX default (reproduced the CI failure
    'module os has no attribute setgroups' on windows-latest)."""
    for name in ("setgroups", "setgid", "setuid", "geteuid"):
        monkeypatch.delattr(os, name, raising=False)
    assert drop_privileges(enabled=False) == "disabled"
    assert drop_privileges(user=None) == "disabled"


def test_disabled_returns_disabled(monkeypatch):
    def boom(*a, **k): raise AssertionError("os must not be touched when disabled")
    # raising=False: Windows has no os.geteuid at all; the point of the test
    # is that the disabled path never calls it.
    monkeypatch.setattr(os, "geteuid", boom, raising=False)
    assert drop_privileges(enabled=False) == "disabled"
    assert drop_privileges(user=None) == "disabled"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX privilege APIs")
def test_non_root_is_a_noop(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "setuid", lambda uid: calls.append(("setuid", uid)))
    assert drop_privileges(user="nobody") == "already-unprivileged"
    assert calls == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX privilege APIs (setuid/pwd)")
def test_root_path_drops_in_order(monkeypatch):
    state = {"euid": 0}
    calls = []

    monkeypatch.setattr(os, "geteuid", lambda: state["euid"])
    monkeypatch.setattr(os, "setgroups", lambda groups: calls.append(("setgroups", tuple(groups))))
    monkeypatch.setattr(os, "setgid", lambda gid: calls.append(("setgid", gid)))
    monkeypatch.setattr(os, "setuid", lambda uid: (calls.append(("setuid", uid)),
                                                   state.update(euid=uid)))
    import pwd as pwd_module
    monkeypatch.setattr(pwd_module, "getpwnam",
                        lambda name: type("PW", (), {"pw_uid": 65534, "pw_gid": 65534})())

    assert drop_privileges(user="nobody") == "dropped"
    assert calls == [("setgroups", (65534,)), ("setgid", 65534), ("setuid", 65534)]
    assert state["euid"] == 65534


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX privilege APIs (pwd)")
def test_unknown_user_raises(monkeypatch):
    import pwd as pwd_module
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(pwd_module, "getpwnam",
                        lambda name: (_ for _ in ()).throw(KeyError(name)))
    with pytest.raises(RuntimeError, match="nobody"):
        drop_privileges(user="nobody")


def test_exit_handlers_registered_and_raise_systemexit(monkeypatch):
    registered = {}
    monkeypatch.setattr(signal, "signal",
                        lambda sig, handler: registered.__setitem__(sig, handler))
    install_exit_handlers()
    assert signal.SIGTERM in registered and signal.SIGINT in registered
    with pytest.raises(SystemExit) as exc:
        registered[signal.SIGTERM](signal.SIGTERM, None)
    assert exc.value.code == 0


def test_install_survives_non_main_thread():
    """signal.signal only works in the main thread: install must not raise."""
    errors = []

    def run():
        try:
            install_exit_handlers()
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(exc)

    t = __import__("threading").Thread(target=run)
    t.start(); t.join(timeout=5)
    assert not errors, f"install_exit_handlers raised in a thread: {errors}"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signal semantics")
def test_sigterm_runs_finally_and_exits_zero(tmp_path):
    """A real SIGTERM must flush (finally) and exit 0 instead of dying hard."""
    marker = tmp_path / "marker"
    script = (
        "import sys, time\n"
        "from core.lifecycle import install_exit_handlers\n"
        "install_exit_handlers()\n"
        "try:\n"
        "    open(sys.argv[1], 'w', encoding='utf-8').write('started')\n"
        "    while True:\n"
        "        time.sleep(0.05)\n"
        "finally:\n"
        "    open(sys.argv[1] + '.flushed', 'w', encoding='utf-8').write('flushed')\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", script, str(marker)],
                            cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 10
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.05)
        assert marker.exists(), "child never started"
        proc.send_signal(signal.SIGTERM)
        out = proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0, f"expected exit 0, got {proc.returncode}: {out}"
    assert Path(str(marker) + ".flushed").exists(), "finally block did not run on SIGTERM"
