"""G4: supply-chain CI — pip-audit job, CycloneDX SBOM job, audit-clean bounds.

pip-audit found known-vulnerable installs in a stock environment (pytest 8.4.2:
PYSEC-2026-1845, fixed only in 9.0.3+; bundled setuptools/pip), so the test
extra must carry the fixed pytest bound and CI must run both an audit job and
an SBOM job over the metadata-installed environment.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _extra(name: str) -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(rf"{name}\s*=\s*\[(.*?)\]", text, re.S)
    assert match, f"[project.optional-dependencies] {name} extra not found"
    return match.group(1)


def _ci() -> str:
    return (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_ci_has_dependency_audit_job():
    ci = _ci()
    assert re.search(r"^  dependency-audit:", ci, re.M), (
        "ci.yml must define a dependency-audit job")
    assert "pip-audit" in ci, "dependency-audit job must run pip-audit"


def test_ci_has_sbom_job_with_artifact():
    ci = _ci()
    assert re.search(r"^  sbom:", ci, re.M), "ci.yml must define an sbom job"
    assert "cyclonedx" in ci, "sbom job must generate a CycloneDX SBOM"
    assert "upload-artifact" in ci, "sbom job must upload the SBOM as an artifact"


def test_audit_tools_declared_in_dev_extra():
    """pip-audit/cyclonedx-py come from metadata, not inline CI installs."""
    extra = _extra("dev")
    assert "pip-audit" in extra, "pip-audit missing from the dev extra"
    assert "cyclonedx" in extra, "cyclonedx-py missing from the dev extra"
    ci = _ci()
    assert not re.search(r"pip install[^\n]*pip-audit", ci), (
        "pip-audit is installed inline in CI instead of metadata")
    assert not re.search(r"pip install[^\n]*cyclonedx", ci), (
        "cyclonedx is installed inline in CI instead of metadata")


def test_pytest_bound_includes_security_fix():
    """PYSEC-2026-1845 (pytest 8.4.2) is only fixed in 9.0.3+; no 8.x fix."""
    extra = _extra("test")
    bound = [dep for dep in re.findall(r'"([^"]+)"', extra) if dep.startswith("pytest")]
    assert bound, "pytest missing from the test extra"
    assert any(re.search(r">=\s*9\.0\.3", dep) for dep in bound), (
        f"pytest bound must include the security fix 9.0.3, got: {bound}")
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    line = [l for l in req.splitlines() if l.startswith("pytest")]
    assert line and re.search(r">=\s*9\.0\.3", line[0]), (
        f"requirements.txt pytest line must include the fix, got: {line}")


def test_sbom_required_components_covered_by_metadata():
    """The SBOM acceptance list (scapy/PyYAML/rich/hypothesis/pytest) must be
    installable purely from pyproject metadata."""
    base = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    deps = base[base.index("dependencies ="):base.index("[project.scripts]")]
    for pkg in ("scapy", "PyYAML", "rich"):
        assert pkg in deps, f"{pkg} missing from base dependencies"
    test_extra = _extra("test")
    for pkg in ("pytest", "hypothesis"):
        assert pkg in test_extra, f"{pkg} missing from the test extra"
