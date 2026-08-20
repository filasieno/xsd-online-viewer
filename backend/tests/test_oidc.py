"""OIDC BFF tests. Existing suites keep OIDC off (OIDC_ISSUER unset)."""

from __future__ import annotations

import json
import time
from dataclasses import asdict

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from app import config as config_module
from app import oidc as oidc_module
from app.main import app
from app.oidc import OidcState, sign_payload

ISSUER = "https://idp.example/"
CLIENT_ID = "1tdb-xsd"
REDIRECT_URI = "https://xsd.1tdb.io/callback"
PUBLIC_URL = "https://xsd.1tdb.io"
COOKIE_SECRET = "test-cookie-secret-at-least-32-bytes-long!!"


@pytest.fixture
def rsa_pair() -> tuple[object, dict[str, object]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = "test-key"
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return private_key, jwk


@pytest.fixture
def oidc_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_module.settings, "oidc_issuer", ISSUER)
    monkeypatch.setattr(config_module.settings, "oidc_client_id", CLIENT_ID)
    monkeypatch.setattr(config_module.settings, "oidc_client_secret", "s3cret")
    monkeypatch.setattr(config_module.settings, "oidc_redirect_uri", REDIRECT_URI)
    monkeypatch.setattr(config_module.settings, "public_url", PUBLIC_URL)
    monkeypatch.setattr(config_module.settings, "cookie_secret", COOKIE_SECRET)
    oidc_module.reset_caches()
    yield
    oidc_module.reset_caches()
    oidc_module.set_http_client(None)


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _id_token(private_key: object, nonce: str, extra: dict[str, object] | None = None) -> str:
    now = int(time.time())
    payload: dict[str, object] = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "email": "ada@1tdb.io",
        "given_name": "Ada",
        "family_name": "Lovelace",
        "name": "Ada Lovelace",
        "roles": ["Operator"],
        "nonce": nonce,
        "exp": now + 3600,
        "iat": now,
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-key"})


def _mock_oidc_http(private_key: object, jwk: dict[str, object], nonce: str) -> httpx.AsyncClient:
    id_token = _id_token(private_key, nonce)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}oauth2/auth",
                    "token_endpoint": f"{ISSUER}oauth2/token",
                    "jwks_uri": f"{ISSUER}.well-known/jwks.json",
                    "end_session_endpoint": f"{ISSUER}oauth2/sessions/logout",
                },
            )
        if path.endswith("/.well-known/jwks.json"):
            return httpx.Response(200, json={"keys": [jwk]})
        if request.method == "POST" and path.endswith("/oauth2/token"):
            auth = request.headers.get("authorization", "")
            assert auth.startswith("Basic ")
            return httpx.Response(200, json={"id_token": id_token})
        return httpx.Response(404, text="not mocked")

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class TestOidcDisabled:
    def test_health_still_ok(self, client: TestClient) -> None:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_me_reports_oidc_off(self, client: TestClient) -> None:
        response = client.get("/api/me")
        assert response.status_code == 200
        assert response.json() == {"oidc": False}

    def test_schema_unauthenticated_still_open(self, client: TestClient) -> None:
        response = client.get("/api/schema/x")
        assert response.status_code == 404


class TestOidcGate:
    def test_health_200_with_oidc_on(self, client: TestClient, oidc_on: None) -> None:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_unauthenticated_schema_401(self, client: TestClient, oidc_on: None) -> None:
        response = client.get("/api/schema/x")
        assert response.status_code == 401
        assert response.json()["error"] == "unauthenticated"

    def test_unauthenticated_root_redirects_to_login(self, client: TestClient, oidc_on: None) -> None:
        response = client.get("/", follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"] == "/login"

    def test_me_401_without_cookie(self, client: TestClient, oidc_on: None) -> None:
        response = client.get("/api/me")
        assert response.status_code == 401


class TestOidcCallback:
    def test_callback_happy_path_sets_session_cookie(
        self,
        client: TestClient,
        oidc_on: None,
        rsa_pair: tuple[object, dict[str, object]],
    ) -> None:
        private_key, jwk = rsa_pair
        state = OidcState(verifier="pkce-verifier", nonce="n0nce-value", state="csrf-state")
        oidc_module.set_http_client(_mock_oidc_http(private_key, jwk, state.nonce))
        cookie = sign_payload(asdict(state))
        response = client.get(
            "/callback",
            params={"code": "auth-code", "state": state.state},
            headers={"cookie": f"{oidc_module.OIDC_COOKIE}={cookie}"},
            follow_redirects=False,
        )
        assert response.status_code == 302
        assert response.headers["location"] == "/"
        assert client.cookies.get(oidc_module.SESSION_COOKIE)
        # Clearing the OIDC cookie is advertised on the response even if the
        # test client jar drops Max-Age=0 cookies.
        set_cookie = ", ".join(response.headers.get_list("set-cookie"))
        assert oidc_module.SESSION_COOKIE in set_cookie
        assert f"{oidc_module.OIDC_COOKIE}=" in set_cookie
