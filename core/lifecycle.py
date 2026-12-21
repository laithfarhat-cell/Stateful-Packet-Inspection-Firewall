"""Privilege separation and graceful shutdown (G1).

Live (NFQUEUE) mode needs root (or ``CAP_NET_ADMIN``) for exactly two things:
binding the queue and inserting/inspecting iptables rules.  After that setup
the packet path itself only needs the already-open queue fd, so the process
drops to an unprivileged account for the rest of its life.

Shutdown: SIGTERM/SIGINT must run ``finally`` blocks (event-log flush, queue
unbind) instead of the default hard termination, and exit with status 0.
"""
from __future__ import annotations

import os
import signal
from typing import Callable, Optional

__all__ = ["drop_privileges", "install_exit_handlers"]


def drop_privileges(user: Optional[str] = "nobody", *,
                    enabled: bool = True,
                    geteuid: Optional[Callable[[], int]] = None,
                    setgroups: Optional[Callable[[list], None]] = None,
                    setgid: Optional[Callable[[int], None]] = None,
                    setuid: Optional[Callable[[int], None]] = None) -> str:
    """Drop root privileges *after* privileged setup has completed.

    Call this only once the NFQUEUE binding and rule installation are done.
    Returns one of:

    * ``"disabled"``            -- ``user`` falsy or ``enabled=False``
    * ``"already-unprivileged"``-- effective uid is not 0, nothing to do
    * ``"dropped"``             -- privileges were dropped to ``user``

    Raises ``RuntimeError`` if the account does not exist or the drop fails
    (euid is still 0 afterwards).  All OS calls are injectable for testing.
    Defaults are resolved at each point of use -- never up front -- so the
    disabled/unprivileged paths do not touch POSIX-only attributes (Windows
    has no os.setgroups/setuid; live mode never runs there anyway).
    """
    if not enabled or not user:
        return "disabled"
    geteuid = geteuid if geteuid is not None else os.geteuid
    if geteuid() != 0:
        return "already-unprivileged"

    import pwd
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise RuntimeError(
            f"--drop-privileges: unknown user {user!r} (create it or pass "
            f"an existing account, or disable with --drop-privileges '' )"
        ) from None
    uid, gid = pw.pw_uid, pw.pw_gid

    setgroups = setgroups if setgroups is not None else os.setgroups
    setgid = setgid if setgid is not None else os.setgid
    setuid = setuid if setuid is not None else os.setuid
    setgroups([gid])      # supplementary groups -> only the target group
    setgid(gid)
    setuid(uid)
    if geteuid() == 0:
        raise RuntimeError(f"failed to drop privileges to {user!r} (euid still 0)")
    return "dropped"


def _raise_system_exit(code: int) -> None:
    raise SystemExit(code)


def install_exit_handlers(*, raise_exit: Callable[[int], None] = _raise_system_exit) -> None:
    """Make SIGTERM/SIGINT unwind the stack so ``finally`` blocks run.

    The default SIGTERM disposition terminates the process *without* running
    ``finally`` (event-log flush, queue unbind, reaper stop).  Raising
    ``SystemExit(0)`` from the handler makes the interpreter unwind normally:
    cleanup runs and the exit status is 0.

    Installation failures (non-main thread, unsupported platform) are
    swallowed -- losing the handler must never prevent startup.
    """

    def _handler(signum, frame):  # noqa: ARG001 - signal API
        raise_exit(0)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError, RuntimeError):  # non-main thread etc.
            continue
