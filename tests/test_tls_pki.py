"""A2: TLS fixture contract.

1. No test may reference an external ``openssl`` binary -- certificates are
   generated in-process with ``cryptography`` so nothing can be skipped
   when the binary is absent, and the extensions are always present
   (Python 3.14's strict verification rejected the old bare
   ``openssl -x509`` certificates with "unsuitable certificate purpose").
2. The ``tls_pki`` fixture must actually carry the extensions the tests
   rely on: critical BasicConstraints, critical KeyUsage, serverAuth
   EKU, the three SAN entries, AKI, and EC P-256 keys.  Trust-anchor
   semantics (client trusts the CA only) are exercised end-to-end by the
   metrics and sink TLS roundtrips, which call
   ``load_verify_locations(ca.pem)`` and nothing else.
"""
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID

_HERE = Path(__file__).resolve().parent


def test_no_external_openssl_binary_in_tests():
    offenders = []
    for path in sorted(_HERE.rglob("*.py")):
        if path == Path(__file__):
            continue          # this guard mentions the needle itself
        text = path.read_text(encoding="utf-8")
        # needles are assembled so this file never contains the literal
        # quoted words either (the grep proof must return nothing).
        needles = ['"open' + 'ssl"', "'open" + "ssl'"]
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(n in line for n in needles):
                offenders.append(f"{path.name}:{lineno}: {line.strip()}")
    assert not offenders, (
        "TLS material must be generated in-process with cryptography, "
        "never via a system openssl binary:\n" + "\n".join(offenders))


def test_tls_pki_fixture_has_required_extensions(tls_pki):
    ca = tls_pki.ca_cert
    leaf = tls_pki.leaf_cert

    # CA: BasicConstraints critical, ca=True, path_length=0.
    bc = ca.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    # CA: KeyUsage critical with exactly keyCertSign + cRLSign.
    ku = ca.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert ku.critical
    assert ku.value.key_cert_sign and ku.value.crl_sign
    assert not ku.value.digital_signature and not ku.value.key_encipherment
    # CA: SubjectKeyIdentifier present.
    ca.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER)

    # Leaf: BasicConstraints critical, ca=False.
    lbc = leaf.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert lbc.critical and lbc.value.ca is False
    # Leaf: KeyUsage critical with digitalSignature + keyEncipherment.
    lku = leaf.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert lku.critical
    assert lku.value.digital_signature and lku.value.key_encipherment
    # Leaf: ExtendedKeyUsage serverAuth (1.3.6.1.5.5.7.3.1).
    eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
    assert "1.3.6.1.5.5.7.3.1" in [oid.dotted_string for oid in eku.value]
    # Leaf: SAN with IP:127.0.0.1, IP:::1, DNS:localhost.
    san = leaf.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    dns = san.value.get_values_for_type(x509.DNSName)
    ips = [str(v) for v in san.value.get_values_for_type(x509.IPAddress)]
    assert dns == ["localhost"]
    assert set(ips) == {"127.0.0.1", "::1"}
    # Leaf: AuthorityKeyIdentifier present, issued by our CA, valid ~1 day.
    leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
    assert leaf.issuer == ca.subject
    expires = leaf.not_valid_after_utc
    assert expires <= tls_pki.now + datetime.timedelta(days=1, hours=1)
    assert expires > tls_pki.now

    # Keys are EC P-256 (fast).
    assert isinstance(ca.public_key(), ec.EllipticCurvePublicKey)
    assert isinstance(leaf.public_key(), ec.EllipticCurvePublicKey)
