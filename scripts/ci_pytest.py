"""Run pytest and emit GitHub Actions ::error:: annotations for failures.

Job logs are hosted on endpoints that restricted networks cannot always
reach, but the check-run annotations API can — and annotations name the
failing tests directly. Works under both bash and pwsh (no shell features).
Exit code matches pytest's. Extra CLI arguments (e.g. ``--junitxml=...``,
``-rA``) are forwarded to pytest untouched.
"""
import os
import subprocess
import sys


def main() -> int:
    extra = sys.argv[1:]
    for arg in extra:
        if arg.startswith("--junitxml="):
            parent = os.path.dirname(arg.split("=", 1)[1])
            if parent:
                os.makedirs(parent, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *extra],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    out = proc.stdout or ""
    sys.stdout.write(out)
    sys.stdout.flush()
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("FAILED ") or stripped.startswith("ERROR "):
            print(f"::error::{stripped}", flush=True)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
