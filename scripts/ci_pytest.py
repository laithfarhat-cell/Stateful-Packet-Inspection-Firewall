"""Run pytest and emit GitHub Actions ::error:: annotations for failures.

Job logs are hosted on endpoints that restricted networks cannot always
reach, but the check-run annotations API can — and annotations name the
failing tests directly. Works under both bash and pwsh (no shell features).
Exit code matches pytest's.
"""
import subprocess
import sys


def main() -> int:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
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
