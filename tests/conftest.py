"""Shared test fixtures.

``tls_pki`` (A2): an in-process certificate authority plus a server leaf,
generated with the ``cryptography`` package -- no external ``openssl``
binary, so every TLS test runs on every platform and Python version.
"""
import datetime as dt
import ipaddress
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Validity: 1 day from issuance (5 minutes of backdate absorbs clock skew).
_VALID_DAYS = 1
_BACKDATE = dt.timedelta(minutes=5)


def _build_pki(directory: Path) -> SimpleNamespace:
    now = dt.datetime.now(dt.timezone.utc)

    # ---- CA: EC P-256, BasicConstraints(ca=True, path_length=0) critical,
    #      KeyUsage(keyCertSign, cRLSign) critical, SubjectKeyIdentifier.
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                            "SPI Test CA (A2 fixture)")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _BACKDATE)
        .not_valid_after(now + dt.timedelta(days=_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                       critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False,
                                     content_commitment=False,
                                     key_encipherment=False,
                                     data_encipherment=False,
                                     key_agreement=False,
                                     key_cert_sign=True, crl_sign=True,
                                     encipher_only=False,
                                     decipher_only=False),
                       critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # ---- Leaf: signed by the CA, BasicConstraints(ca=False) critical,
    #      KeyUsage(digitalSignature, keyEncipherment) critical,
    #      ExtendedKeyUsage(serverAuth), SAN IP:127.0.0.1 + IP:::1 +
    #      DNS:localhost, AuthorityKeyIdentifier, validity 1 day.
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                    "localhost")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _BACKDATE)
        .not_valid_after(now + dt.timedelta(days=_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,
                                     content_commitment=False,
                                     key_encipherment=True,
                                     data_encipherment=False,
                                     key_agreement=False,
                                     key_cert_sign=False, crl_sign=False,
                                     encipher_only=False,
                                     decipher_only=False),
                       critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("::1")),
            ]),
            critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = directory / "ca.pem"
    leaf_pem = directory / "leaf.pem"
    leaf_key_pem = directory / "leaf-key.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()))
    return SimpleNamespace(ca_pem=ca_pem, leaf_pem=leaf_pem,
                           leaf_key_pem=leaf_key_pem,
                           ca_cert=ca_cert, leaf_cert=leaf_cert,
                           now=now)


@pytest.fixture
def tls_pki(tmp_path):
    """CA + server leaf in tmp_path. Clients must trust the CA only."""
    return _build_pki(tmp_path)
