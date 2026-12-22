"""Bug 2: test dependencies must live in project metadata, not CI inline.

On a fresh clone `pip install -r requirements.txt && pytest -q` must work:
hypothesis (used by tests/test_fuzz.py and tests/test_properties.py) has to be
declared in requirements.txt and in the pyproject `test` extra, and CI must
install from that metadata so an incomplete metadata file fails CI instead of
only failing local runs.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _extra(name: str) -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(rf"{name}\s*=\s*\[(.*?)\]", text, re.S)
    assert match, f"[project.optional-dependencies] {name} extra not found"
    return match.group(1)


def test_hypothesis_declared_in_test_extra_with_version_bound():
    extra = _extra("test")
    bound = [dep for dep in re.findall(r'"([^"]+)"', extra) if dep.startswith("hypothesis")]
    assert bound, "hypothesis missing from the pyproject test extra"
    assert any(">=" in dep and "<" in dep for dep in bound), (
        f"hypothesis needs a version bound, got: {bound}")


def test_hypothesis_declared_in_requirements():
    lines = [line.strip() for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()]
    assert any(line.startswith("hypothesis") for line in lines), (
        "hypothesis missing from requirements.txt")


def test_dev_extra_declares_linters():
    extra = _extra("dev")
    assert "ruff" in extra, "ruff missing from the dev extra"
    assert "mypy" in extra, "mypy missing from the dev extra"


def test_ci_installs_from_project_metadata():
    text = (ROOT / ".github/workflows" / "ci.yml").read_text(encoding="utf-8")
    # Test job installs everything from the project metadata...
    assert 'pip install -e ".[test,dev]"' in text, (
        "CI test job must install via pip install -e \".[test,dev]\"")
    # ...and the container test step uses the test extra too.
    assert "pip install -q '.[test]'" in text, (
        "CI container test step must install via the [test] extra")
    # No test/dev packages may be listed inline in CI any more, otherwise an
    # incomplete pyproject/requirements would keep passing CI while failing
    # fresh local clones.  (The SBOM job may *mention* package names in its
    # component check — only inline installs are forbidden.)
    assert not re.search(r"pip install[^\n]*\bhypothesis\b", text), (
        "hypothesis is installed inline in CI")
    assert not re.search(r"pip install[^\n]*\bmypy\b", text), (
        "mypy is installed inline in CI")
    assert not re.search(r"pip install[^\n]*\bruff\b", text), (
        "ruff is installed inline in CI")


def test_readme_documents_single_install_command():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert 'pip install -e ".[test,dev]"' in readme, (
        "README install section must show the same command CI uses")
