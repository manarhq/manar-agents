import datetime as dt
import json
import stat

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from manar_agents.identity import EnrollmentError, Identity, enroll, generate_csr, token_parts

TOKEN = "acme:soc-agent:s3cret"


def test_csr_carries_exactly_one_san_uri():
    csr_pem, key_pem = generate_csr("agent://acme/soc-agent")
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(san) == [x509.UniformResourceIdentifier("agent://acme/soc-agent")]
    assert len(csr.extensions) == 1
    assert csr.is_signature_valid
    public_key = csr.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp256r1"
    assert b"PRIVATE KEY" in key_pem and "PRIVATE KEY" not in csr_pem


def test_token_parts_matches_sdk_node_format():
    assert token_parts(TOKEN) == ("acme", "soc-agent")
    assert token_parts("a:b") is None
    assert token_parts("a::c") is None


def _signing_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def test_enroll_keeps_key_local_and_writes_0600_identity(tmp_path):
    ca_key, ca_cert = _signing_ca()
    seen: list[dict[str, str]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path == "/agents/enroll"
        body = json.loads(request.content)
        seen.append(body)
        csr = x509.load_pem_x509_csr(body["csr"].encode())
        now = dt.datetime.now(dt.UTC)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(2)
            .not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=1))
            .sign(ca_key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        return httpx2.Response(
            201,
            json={
                "certificate": leaf.public_bytes(pem).decode(),
                "caChain": ca_cert.public_bytes(pem).decode(),
                "serialNumber": "02",
                "notBefore": now.isoformat(),
                "notAfter": now.isoformat(),
            },
        )

    ident_dir = tmp_path / "identity"
    ident = enroll(
        "http://api.test",
        TOKEN,
        "acme",
        "soc-agent",
        ident_dir,
        transport=httpx2.MockTransport(handler),
    )

    assert set(seen[0]) == {"token", "csr"}
    assert "PRIVATE KEY" not in json.dumps(seen[0])
    for path in (ident.key_path, ident.cert_path, ident.ca_path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(ident_dir.stat().st_mode) == 0o700
    ident.ssl_context()  # key matches the issued certificate, CA chain loads


def test_enroll_refuses_mismatched_slugs_before_any_request(tmp_path):
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError("no request expected")

    with pytest.raises(EnrollmentError, match="do not match"):
        enroll(
            "http://api.test",
            TOKEN,
            "acme",
            "other",
            tmp_path,
            transport=httpx2.MockTransport(handler),
        )


def test_enroll_rejected_token_writes_nothing(tmp_path):
    transport = httpx2.MockTransport(lambda r: httpx2.Response(401, json={"message": "Invalid"}))
    with pytest.raises(EnrollmentError, match="HTTP 401"):
        enroll("http://api.test", TOKEN, "acme", "soc-agent", tmp_path / "id", transport=transport)
    assert not Identity(tmp_path / "id").exists()
