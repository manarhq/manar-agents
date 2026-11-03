"""Agent identity: local key + CSR, one-time-token enrollment, mTLS context.

Port of manar-api ``packages/sdk-node/src/{csr,enrollment-token,manar-agent}.ts`` so there is
one enrollment protocol and two clients. The private key is generated here, written once to
``identity_dir`` with 0600 permissions, and never sent anywhere: only the CSR (public half)
goes to ``POST /agents/enroll``.
"""

from __future__ import annotations

import ipaddress
import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

KEY_FILE = "agent.key.pem"
CERT_FILE = "agent.cert.pem"
CA_FILE = "ca-chain.pem"


class EnrollmentError(Exception):
    pass


def agent_identifier(tenant_slug: str, agent_slug: str) -> str:
    return f"agent://{tenant_slug}/{agent_slug}"


def token_parts(token: str) -> tuple[str, str] | None:
    """``<tenantSlug>:<agentSlug>:<secret>`` -> (tenant, agent), as in enrollment-token.ts."""
    parts = token.split(":")
    if len(parts) != 3 or not all(parts):
        return None
    return parts[0], parts[1]


def generate_csr(identifier: str) -> tuple[str, bytes]:
    """ECDSA P-256 key + CSR whose only SAN is the URI ``identifier``.

    Returns (csr_pem, private_key_pem). Same algorithm and subject as sdk-node's csr.ts.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identifier)]))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identifier)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key_pem


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def check_enroll_endpoint(api_endpoint: str, *, allow_http_localhost: bool = False) -> None:
    """Enrollment sends the one-time token and returns the CA every later call trusts, so it
    needs HTTPS. Plain HTTP only to a loopback host, and only with the explicit dev flag."""
    url = urlsplit(api_endpoint)
    if url.scheme == "https":
        return
    if url.scheme == "http" and allow_http_localhost and _is_loopback(url.hostname):
        return
    raise EnrollmentError(
        f"refusing to enroll over {url.scheme or 'an unknown scheme'}://: use https:// "
        "(plain http only to localhost with MANAR_ALLOW_HTTP_LOCALHOST=1)"
    )


def _normalize_fingerprint(value: str) -> str:
    return value.replace(":", "").strip().lower()


def verify_issued(
    cert_pem: str,
    ca_chain_pem: str,
    key_pem: bytes,
    identifier: str,
    ca_fingerprint: str | None = None,
) -> list[x509.Certificate]:
    """Check the enrollment response and return the CA certificates to trust from now on.

    The certificate must carry our key and our SAN URI and chain, signature by signature,
    through ``caChain``; every certificate in ``caChain`` must be on that path, so the server
    cannot slip in an extra CA. With ``ca_fingerprint`` (SHA-256 of a CA certificate, hex),
    that CA must be on the path and is the only one returned: it is the sole trust anchor.
    """
    try:
        leaf = x509.load_pem_x509_certificate(cert_pem.encode())
        chain = x509.load_pem_x509_certificates(ca_chain_pem.encode())
    except ValueError as exc:
        raise EnrollmentError("enrollment response holds an unreadable certificate") from exc

    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    key = serialization.load_pem_private_key(key_pem, password=None)
    if leaf.public_key().public_bytes(*spki) != key.public_key().public_bytes(*spki):
        raise EnrollmentError("issued certificate does not carry this agent's key")
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is None or san.get_values_for_type(x509.UniformResourceIdentifier) != [identifier]:
        raise EnrollmentError(f"issued certificate is not for {identifier}")

    path: list[x509.Certificate] = []
    cert = leaf
    while not path or cert.issuer != cert.subject:
        issuer = next((c for c in chain if c.subject == cert.issuer and c not in path), None)
        if issuer is None:
            if path:
                break  # chain ends at an intermediate; the TLS stack accepts a partial chain
            raise EnrollmentError("issued certificate does not chain to the returned caChain")
        try:
            ca = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            cert.verify_directly_issued_by(issuer)
        except (x509.ExtensionNotFound, ValueError, TypeError, InvalidSignature) as exc:
            raise EnrollmentError(
                "issued certificate does not chain to the returned caChain"
            ) from exc
        if not ca:
            raise EnrollmentError("caChain holds a certificate that is not a CA")
        path.append(issuer)
        cert = issuer

    if any(c not in path for c in chain):
        raise EnrollmentError("caChain holds certificates that are not on the issuing path")
    if ca_fingerprint is None:
        return path
    pinned = _normalize_fingerprint(ca_fingerprint)
    anchor = [c for c in path if c.fingerprint(hashes.SHA256()).hex() == pinned]
    if not anchor:
        raise EnrollmentError("issued certificate does not chain to the pinned CA")
    return anchor


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)  # O_CREAT mode does not apply to an existing file


@dataclass(frozen=True)
class Identity:
    directory: Path

    @property
    def key_path(self) -> Path:
        return self.directory / KEY_FILE

    @property
    def cert_path(self) -> Path:
        return self.directory / CERT_FILE

    @property
    def ca_path(self) -> Path:
        return self.directory / CA_FILE

    def exists(self) -> bool:
        return all(p.is_file() for p in (self.key_path, self.cert_path, self.ca_path))

    def ssl_context(self) -> ssl.SSLContext:
        """Client-cert TLS context that trusts only the CA chain returned at enrollment."""
        if not self.exists():
            raise EnrollmentError(f"no enrolled identity in {self.directory}; run `enroll` first")
        ctx = ssl.create_default_context(cafile=str(self.ca_path))
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        return ctx


def enroll(
    api_endpoint: str,
    token: str,
    tenant_slug: str,
    agent_slug: str,
    identity_dir: Path,
    *,
    allow_http_localhost: bool = False,
    ca_fingerprint: str | None = None,
    transport: httpx2.BaseTransport | None = None,
) -> Identity:
    check_enroll_endpoint(api_endpoint, allow_http_localhost=allow_http_localhost)
    parsed = token_parts(token)
    if parsed is None:
        raise EnrollmentError("malformed enrollment token")
    if parsed != (tenant_slug, agent_slug):
        # The server derives the expected SAN from the token; a mismatch would only fail there.
        raise EnrollmentError("--tenant/--agent do not match the enrollment token")

    identifier = agent_identifier(tenant_slug, agent_slug)
    csr_pem, key_pem = generate_csr(identifier)

    with httpx2.Client(timeout=30, trust_env=False, transport=transport) as http:
        resp = http.post(f"{api_endpoint}/agents/enroll", json={"token": token, "csr": csr_pem})
    if resp.status_code not in (200, 201):
        # 401 is deliberately uniform server-side (unknown/used/expired token look the same).
        raise EnrollmentError(f"enrollment failed: HTTP {resp.status_code}")
    body = resp.json()
    cert, ca_chain = body.get("certificate"), body.get("caChain")
    if not isinstance(cert, str) or not isinstance(ca_chain, str):
        raise EnrollmentError("enrollment response is missing certificate or caChain")
    trusted = verify_issued(cert, ca_chain, key_pem, identifier, ca_fingerprint)

    identity_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(identity_dir, 0o700)
    ident = Identity(identity_dir)
    _write_private(ident.key_path, key_pem)
    _write_private(ident.cert_path, cert.encode())
    # Only the verified path (or the pinned CA alone) becomes the trust store, never caChain.
    _write_private(
        ident.ca_path,
        b"".join(c.public_bytes(serialization.Encoding.PEM) for c in trusted),
    )
    return ident
