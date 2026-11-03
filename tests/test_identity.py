import datetime as dt
import json
import stat
from collections.abc import Callable

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from manar_agents.identity import EnrollmentError, Identity, enroll, generate_csr, token_parts

API = "https://api.test"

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


def _issuing_handler(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    seen: list[dict[str, str]] | None = None,
    *,
    returned_chain: list[x509.Certificate] | None = None,
) -> Callable[[httpx2.Request], httpx2.Response]:
    """A fake manar-api that signs the CSR verbatim (subject and SAN), as OpenBao does."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path == "/agents/enroll"
        body = json.loads(request.content)
        if seen is not None:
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
            .add_extension(
                csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value,
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        return httpx2.Response(
            201,
            json={
                "certificate": leaf.public_bytes(pem).decode(),
                "caChain": "".join(
                    c.public_bytes(pem).decode() for c in (returned_chain or [ca_cert])
                ),
                "serialNumber": "02",
                "notBefore": now.isoformat(),
                "notAfter": now.isoformat(),
            },
        )

    return handler


def test_enroll_keeps_key_local_and_writes_0600_identity(tmp_path):
    ca_key, ca_cert = _signing_ca()
    seen: list[dict[str, str]] = []
    handler = _issuing_handler(ca_key, ca_cert, seen)

    ident_dir = tmp_path / "identity"
    ident = enroll(
        API,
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
            API,
            TOKEN,
            "acme",
            "other",
            tmp_path,
            transport=httpx2.MockTransport(handler),
        )


def test_enroll_rejected_token_writes_nothing(tmp_path):
    transport = httpx2.MockTransport(lambda r: httpx2.Response(401, json={"message": "Invalid"}))
    with pytest.raises(EnrollmentError, match="HTTP 401"):
        enroll(API, TOKEN, "acme", "soc-agent", tmp_path / "id", transport=transport)
    assert not Identity(tmp_path / "id").exists()


@pytest.mark.parametrize(
    ("endpoint", "allow"),
    [
        ("http://api.test", False),
        ("http://api.test", True),  # the dev flag never covers a remote host
        ("http://localhost:3000", False),  # loopback still needs the explicit flag
        ("http://10.0.0.5:3000", True),
        ("ftp://api.test", True),
        ("api.test", True),
    ],
)
def test_enroll_refuses_plain_http_before_sending_the_token(tmp_path, endpoint, allow):
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError("the token must not be sent")

    with pytest.raises(EnrollmentError, match="refusing to enroll"):
        enroll(
            endpoint,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            allow_http_localhost=allow,
            transport=httpx2.MockTransport(handler),
        )


@pytest.mark.parametrize(
    "endpoint", ["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"]
)
def test_dev_flag_allows_plain_http_to_loopback_only(tmp_path, endpoint):
    ca_key, ca_cert = _signing_ca()
    ident = enroll(
        endpoint,
        TOKEN,
        "acme",
        "soc-agent",
        tmp_path / "id",
        allow_http_localhost=True,
        transport=httpx2.MockTransport(_issuing_handler(ca_key, ca_cert)),
    )
    assert ident.exists()


def test_pinned_ca_fingerprint_accepts_the_real_ca(tmp_path):
    ca_key, ca_cert = _signing_ca()
    pin = ca_cert.fingerprint(hashes.SHA256()).hex(":").upper()
    ident = enroll(
        API,
        TOKEN,
        "acme",
        "soc-agent",
        tmp_path / "id",
        ca_fingerprint=pin,
        transport=httpx2.MockTransport(_issuing_handler(ca_key, ca_cert)),
    )
    assert ident.exists()


def test_substituted_ca_is_refused_by_the_pin_and_nothing_is_written(tmp_path):
    _, real_ca = _signing_ca()
    evil_key, evil_ca = _signing_ca()
    with pytest.raises(EnrollmentError, match="pinned CA"):
        enroll(
            API,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            ca_fingerprint=real_ca.fingerprint(hashes.SHA256()).hex(),
            transport=httpx2.MockTransport(_issuing_handler(evil_key, evil_ca)),
        )
    assert not (tmp_path / "id").exists()


def test_certificate_not_signed_by_the_returned_chain_is_refused(tmp_path):
    ca_key, ca_cert = _signing_ca()
    _, other_ca = _signing_ca()
    handler = _issuing_handler(ca_key, ca_cert, returned_chain=[other_ca])
    with pytest.raises(EnrollmentError, match="does not chain"):
        enroll(
            API,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            transport=httpx2.MockTransport(handler),
        )
    assert not (tmp_path / "id").exists()


def test_certificate_for_another_key_is_refused(tmp_path):
    ca_key, ca_cert = _signing_ca()
    inner = _issuing_handler(ca_key, ca_cert)

    def handler(request: httpx2.Request) -> httpx2.Response:
        other_csr, _ = generate_csr("agent://acme/soc-agent")
        body = json.loads(request.content)
        body["csr"] = other_csr
        return inner(httpx2.Request("POST", request.url, json=body))

    with pytest.raises(EnrollmentError, match="this agent's key"):
        enroll(
            API,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            transport=httpx2.MockTransport(handler),
        )


def _intermediate(
    root_key: ec.EllipticCurvePrivateKey, root: x509.Certificate
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test intermediate")]))
        .issuer_name(root.subject)
        .public_key(key.public_key())
        .serial_number(3)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    return key, cert


def _stored_cas(ident: Identity) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(ident.ca_path.read_bytes())


def test_an_extra_ca_appended_to_the_chain_is_never_trusted(tmp_path):
    ca_key, ca_cert = _signing_ca()
    _, attacker_ca = _signing_ca()
    handler = _issuing_handler(ca_key, ca_cert, returned_chain=[ca_cert, attacker_ca])
    with pytest.raises(EnrollmentError, match="not on the issuing path"):
        enroll(
            API,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            transport=httpx2.MockTransport(handler),
        )
    assert not (tmp_path / "id").exists()


def test_without_a_pin_only_the_verified_path_is_stored(tmp_path):
    root_key, root = _signing_ca()
    int_key, inter = _intermediate(root_key, root)
    handler = _issuing_handler(int_key, inter, returned_chain=[inter, root])
    ident = enroll(
        API, TOKEN, "acme", "soc-agent", tmp_path / "id", transport=httpx2.MockTransport(handler)
    )
    assert _stored_cas(ident) == [inter, root]


def test_with_a_pin_only_the_pinned_ca_is_stored(tmp_path):
    root_key, root = _signing_ca()
    int_key, inter = _intermediate(root_key, root)
    handler = _issuing_handler(int_key, inter, returned_chain=[inter, root])
    ident = enroll(
        API,
        TOKEN,
        "acme",
        "soc-agent",
        tmp_path / "id",
        ca_fingerprint=root.fingerprint(hashes.SHA256()).hex(),
        transport=httpx2.MockTransport(handler),
    )
    assert _stored_cas(ident) == [root]


def test_a_chain_without_the_pinned_ca_is_refused(tmp_path):
    root_key, root = _signing_ca()
    int_key, inter = _intermediate(root_key, root)
    # A valid chain that stops at the intermediate: the pinned root is not in it.
    handler = _issuing_handler(int_key, inter, returned_chain=[inter])
    with pytest.raises(EnrollmentError, match="pinned CA"):
        enroll(
            API,
            TOKEN,
            "acme",
            "soc-agent",
            tmp_path / "id",
            ca_fingerprint=root.fingerprint(hashes.SHA256()).hex(),
            transport=httpx2.MockTransport(handler),
        )
    assert not (tmp_path / "id").exists()
