"""Shared TLS certificate generation for server and agent.

Built on the ``cryptography`` library (a transitive dependency of the TLS
stack) so we can attach a subjectAltName. The agent verifies the server
with ``check_hostname=True`` against ``emeraldeye.io``; a SAN makes that
verification correct rather than relying on OpenSSL's deprecated fallback
to the certificate's CommonName.
"""

from __future__ import annotations

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from emeraldeye._atomicio import fsync_parent

_VALIDITY_SECONDS = 10 * 365 * 24 * 60 * 60


def generate_selfsigned_cert(
    cert_file: str,
    key_file: str,
    cn: str = "",
    validity_seconds: int = _VALIDITY_SECONDS,
) -> bytes:
    """Generate a self-signed RSA-2048 cert, write PEM files, return cert bytes.

    When ``cn`` is set the certificate carries both a CommonName and a
    matching ``subjectAltName:DNS`` entry. The private key is written 0600
    (it is the core secret backing the TLS identity) and fsync'd; the public
    cert is written 0644 and fsync'd.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else []
    )
    # Naive UTC datetimes: accepted across cryptography versions without the
    # tz-aware deprecation noise.
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        # Backdate notBefore a minute to tolerate small clock skew.
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(seconds=validity_seconds))
    )
    if cn:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False,
        )
    cert = builder.sign(private_key=key, algorithm=hashes.SHA512())

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_secret(key_file, key_pem)
    _write_public(cert_file, cert_pem)
    return cert_pem


def _write_secret(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)  # in case the file pre-existed wider
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fsync_parent(path)  # make the new dirent durable too


def _write_public(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fsync_parent(path)
