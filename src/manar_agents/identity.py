"""Agent identity: local key + CSR, one-time-token enrollment, mTLS context.

Port of manar-api ``packages/sdk-node/src/{csr,enrollment-token,manar-agent}.ts`` so there is
one enrollment protocol and two clients. The private key is generated here, written once to
``identity_dir`` with 0600 permissions, and never sent anywhere: only the CSR (public half)
goes to ``POST /agents/enroll``.
"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass
from pathlib import Path

import httpx2
from cryptography import x509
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
    transport: httpx2.BaseTransport | None = None,
) -> Identity:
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

    identity_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(identity_dir, 0o700)
    ident = Identity(identity_dir)
    _write_private(ident.key_path, key_pem)
    _write_private(ident.cert_path, cert.encode())
    _write_private(ident.ca_path, ca_chain.encode())
    return ident
