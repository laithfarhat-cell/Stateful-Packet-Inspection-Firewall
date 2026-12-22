"""G7: SECURITY.md exists with the required sections, and README links it
from a 'Production deployment' section (test_packaging-style docs guard)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_SECTIONS = [
    "## Threat model and trust boundaries",
    "## Hardening checklist",
    "## Monitoring and alerting",
    "## Known limitations",
    "## Vulnerability reporting",
]


def test_security_md_exists_with_required_sections():
    path = ROOT / "SECURITY.md"
    assert path.exists(), "SECURITY.md is required"
    text = path.read_text(encoding="utf-8")
    positions = []
    for section in REQUIRED_SECTIONS:
        assert section in text, f"SECURITY.md must contain the section {section!r}"
        positions.append(text.index(section))
    # Sections appear in the documented order (each exactly once).
    assert positions == sorted(positions), "sections out of order"
    for section in REQUIRED_SECTIONS:
        assert text.count(section) == 1, f"section {section!r} must appear once"


def test_security_md_covers_operational_anchors():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    # Privilege separation + hardening controls from G1/G5.
    assert "--drop-privileges" in text
    assert "no-new-privileges" in text
    # Sink secret handling from G6.
    assert "SPI_SPECTRA_TOKEN" in text
    # Monitoring must reference the real metric names.
    assert "spi_packets_total" in text
    assert "spi_eventlog_events" in text
    # Supply-chain tooling from G4.
    assert "pip-audit" in text


def test_readme_links_security_md_from_production_deployment():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Production deployment" in readme, (
        "README must have a 'Production deployment' section")
    assert "[SECURITY.md](SECURITY.md)" in readme, (
        "README production section must link SECURITY.md")
