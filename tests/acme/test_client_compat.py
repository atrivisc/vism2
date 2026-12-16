"""Checks the parts of the ACME responses that strict clients (certbot) depend on.

certbot itself can't be installed next to this project, its client library is
also a top level package called "acme", so the requests are built by hand.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto import jws
from jwcrypto.jwk import JWK
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from vism_lib.config import Security
from vism_lib.data.validation import DataValidation

from acme.acme import VismACMEController
from acme.config import AcmeConfig, Profile
from acme.database import VismAcmeDatabase
from acme.db import ErrorEntity, OrderStatus
from acme.validators import Http01Validator
from tests.ca._helpers import FakeDataExchange, FakeS3Client

BASE_URL = "http://acme.test"


class AcmeClient:
    """Minimal ACME client that calls the ASGI app directly."""

    def __init__(self, controller: VismACMEController):
        self.controller = controller
        self.key = JWK.generate(kty="EC", crv="P-256")
        self.kid = None

    def request(self, method: str, url: str, body: bytes = b"") -> SimpleNamespace:
        sent = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        path = urlsplit(url).path
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
            "root_path": "", "query_string": b"", "client": ("127.0.0.1", 1234), "server": ("acme.test", 80),
            "headers": [(b"host", b"acme.test"), (b"content-type", b"application/jose+json")],
        }
        asyncio.run(self.controller.api(scope, receive, send))

        raw = b"".join(message.get("body", b"") for message in sent[1:])
        headers = {key.decode(): value.decode() for key, value in sent[0]["headers"]}
        is_json = "json" in headers.get("content-type", "")
        return SimpleNamespace(status=sent[0]["status"], headers=headers, body=json.loads(raw) if is_json else raw.decode())

    def post(self, url: str, payload: dict | None = None) -> SimpleNamespace:
        """Signed POST, or POST-as-GET without a payload."""
        url = url if url.startswith("http") else BASE_URL + url
        protected = {"alg": "ES256", "url": url, "nonce": self.request("HEAD", "/new-nonce").headers["replay-nonce"]}
        if self.kid and not url.endswith("/new-account"):
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self.key.export_public(as_dict=True)

        token = jws.JWS(b"" if payload is None else json.dumps(payload).encode())
        token.add_signature(self.key, protected=json.dumps(protected))
        encoded_protected, encoded_payload, signature = token.serialize(compact=True).split(".")
        return self.request("POST", url, json.dumps({
            "protected": encoded_protected, "payload": encoded_payload, "signature": signature
        }).encode())

    def register(self) -> SimpleNamespace:
        response = self.post("/new-account", {"contact": ["mailto:old@example.com"]})
        assert response.status == 201
        self.kid = response.headers["location"]
        return response

    def new_order(self) -> SimpleNamespace:
        response = self.post("/new-order", {"identifiers": [{"type": "dns", "value": "localhost"}]})
        assert response.status == 201
        return response


@pytest.fixture
def client(monkeypatch) -> AcmeClient:
    async def skip_validation(_self):
        """The tests set the validation result themselves."""

    monkeypatch.setattr(Http01Validator, "validate", skip_validation)

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    config = AcmeConfig(
        security=Security(data_validation_key="test-key"),
        profiles=[Profile(name="default", ca="int_ca", days=30, default=True, allowed_challenge_types=["http-01"])],
    )
    database = VismAcmeDatabase(engine, DataValidation(validation_key="test-key"))
    return AcmeClient(VismACMEController(config, database, FakeDataExchange(), FakeS3Client()))


def test_challenge_response_links_to_its_authz(client):
    client.register()
    authz_url = client.new_order().body["authorizations"][0]
    challenge = client.post(authz_url).body["challenges"][0]

    response = client.post(challenge["url"], {})

    assert response.status == 200
    assert response.headers["link"] == f'<{authz_url}>;rel="up"'
    assert response.body["url"] == challenge["url"]


def test_certificate_response_has_nonce(client):
    client.register()
    order_url = client.new_order().headers["location"]
    database = client.controller.database
    order = database.get_order_by_id(order_url.rsplit("/", 1)[-1])
    order.status = OrderStatus.VALID
    order.crt_pem = _self_signed_pem()
    database.save_to_db(order)

    response = client.post(client.post(order_url).body["certificate"])

    assert response.status == 200
    assert response.headers["content-type"].startswith("application/pem-certificate-chain")
    assert response.headers["replay-nonce"]


def test_failed_authz_is_readable(client):
    client.register()
    authz_url = client.new_order().body["authorizations"][0]
    database = client.controller.database
    authz = database.get_authz_by_id(authz_url.rsplit("/", 1)[-1])
    challenge = database.get_challenges_by_authz_id(authz.id)[0]
    challenge.status = "invalid"
    database.save_to_db(challenge)
    authz.status = "invalid"
    authz.error = database.save_to_db(ErrorEntity(type="connection", title="Failed", detail="Connection refused"))
    database.save_to_db(authz)

    response = client.post(authz_url)

    assert response.status == 200
    assert response.body["status"] == "invalid"
    assert response.body["challenges"][0]["error"] == {
        "type": "urn:ietf:params:acme:error:connection", "title": "Failed", "detail": "Connection refused"
    }


def test_invalid_order_is_readable_but_not_usable(client):
    client.register()
    order_url = client.new_order().headers["location"]
    database = client.controller.database
    order = database.get_order_by_id(order_url.rsplit("/", 1)[-1])
    order.set_error(ErrorEntity(type="serverInternal", title="Failed", detail="CA is broken"))
    database.save_to_db(order)

    response = client.post(order_url)
    assert response.status == 200
    assert response.body["status"] == "invalid"
    assert response.body["error"]["detail"] == "CA is broken"

    for path in ("finalize", "certificate"):
        response = client.post(f"{order_url}/{path}", {"csr": "AA"})
        assert response.status == 403
        assert response.body["type"].endswith(":orderNotReady")


@pytest.mark.parametrize("contact", [["mailto:new@example.com"], []])
def test_account_is_usable_after_contact_update(client, contact):
    client.register()

    response = client.post(client.kid, {"contact": contact})
    assert response.status == 200
    assert response.body["contact"] == contact

    # Fails with an invalid database signature if the update was partly reverted
    response = client.post("/new-account", {"onlyReturnExisting": True})
    assert response.status == 200
    assert response.body["contact"] == contact


def test_only_return_existing_does_not_create_account(client):
    for _ in range(2):
        response = client.post("/new-account", {"onlyReturnExisting": True})
        assert response.status == 400
        assert response.body["type"].endswith(":accountDoesNotExist")


def _self_signed_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = x509.CertificateBuilder(
        subject_name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")]),
        issuer_name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA")]),
        public_key=key.public_key(), serial_number=1,
        not_valid_before=now, not_valid_after=now + timedelta(days=1),
    ).sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()
