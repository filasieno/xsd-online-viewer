"""Optional OIDC BFF: confidential Hydra client, PKCE S256, HMAC session cookies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from app.config import settings

logger = logging.getLogger("app.oidc")

SESSION_COOKIE = "xsd_session"
OIDC_COOKIE = "xsd_oidc"
SESSION_TTL = 8 * 60 * 60
OIDC_COOKIE_TTL = 600
_CACHE_TTL_SEC = 300

_PUBLIC_EXACT = frozenset(
    {
        "/api/health",
        "/login",
        "/callback",
        "/logout",
        "/favicon.ico",
        "/favicon.svg",
        "/robots.txt",
    }
)

_http_client: httpx.AsyncClient | None = None
_discovery_cache: tuple[float, dict[str, Any]] | None = None
_jwks_cache: tuple[float, list[dict[str, Any]]] | None = None


@dataclass
class Session:
    sub: str
    email: str
    given_name: str
    family_name: str
    name: str
    roles: list[str]
    exp: int


@dataclass
class OidcState:
    verifier: str
    nonce: str
    state: str


def reset_caches() -> None:
    global _discovery_cache, _jwks_cache
    _discovery_cache = None
    _jwks_cache = None


def set_http_client(client: httpx.AsyncClient | None) -> None:
    global _http_client
    _http_client = client


def _http() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None:
        _http_client = httpx.AsyncClient(timeout=10.0)
    return _http_client


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


def _cookie_secure() -> bool:
    return settings.public_url.startswith("https://")


def sign_payload(payload: object) -> str:
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    digest = hmac.new(settings.cookie_secret.encode(), body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64url(digest)}"


def verify_payload(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    dot = token.rfind(".")
    if dot <= 0:
        return None
    body, sig = token[:dot], token[dot + 1 :]
    expected = _b64url(hmac.new(settings.cookie_secret.encode(), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        parsed = json.loads(_b64url_decode(body))
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _set_cookie(response: Response, name: str, value: str, max_age: int) -> None:
    response.set_cookie(
        key=name,
        value=value,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(),
    )


def _clear_cookie(response: Response, name: str) -> None:
    response.delete_cookie(
        key=name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(),
    )


def _is_public(path: str) -> bool:
    if path in _PUBLIC_EXACT:
        return True
    if path.startswith("/assets/"):
        return True
    if path.startswith("/favicon"):
        return True
    return path == "/robots.txt" or path.startswith("/robots")


async def discovery() -> dict[str, Any]:
    global _discovery_cache
    now = time.time()
    if _discovery_cache is not None and now - _discovery_cache[0] < _CACHE_TTL_SEC:
        return _discovery_cache[1]
    url = f"{settings.oidc_issuer}.well-known/openid-configuration"
    response = await _http().get(url)
    response.raise_for_status()
    doc = response.json()
    if not isinstance(doc, dict):
        raise ValueError("discovery document")
    _discovery_cache = (now, doc)
    return doc


async def jwks() -> list[dict[str, Any]]:
    global _jwks_cache
    now = time.time()
    if _jwks_cache is not None and now - _jwks_cache[0] < _CACHE_TTL_SEC:
        return _jwks_cache[1]
    doc = await discovery()
    jwks_uri = doc.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise ValueError("jwks_uri")
    response = await _http().get(jwks_uri)
    response.raise_for_status()
    body = response.json()
    keys = body.get("keys") if isinstance(body, dict) else None
    if not isinstance(keys, list):
        raise ValueError("jwks keys")
    typed = [key for key in keys if isinstance(key, dict)]
    _jwks_cache = (now, typed)
    return typed


def _key_for_token(id_token: str, keys: list[dict[str, Any]]) -> Any:
    header = jwt.get_unverified_header(id_token)
    if header.get("alg") != "RS256":
        raise ValueError("id_token alg")
    kid = header.get("kid")
    for jwk in keys:
        if kid is None or jwk.get("kid") == kid:
            return PyJWK.from_dict(jwk).key
    raise ValueError("id_token kid")


async def verify_id_token(id_token: str, nonce: str) -> Session:
    keys = await jwks()
    key = _key_for_token(id_token, keys)
    issuers = [settings.oidc_issuer, settings.oidc_issuer.rstrip("/")]
    try:
        payload = jwt.decode(
            id_token,
            key=key,
            algorithms=["RS256"],
            audience=settings.oidc_client_id,
            issuer=issuers,
            leeway=60,
            options={"require": ["exp", "iss", "aud"]},
        )
    except InvalidTokenError as exc:
        raise ValueError(f"id_token: {exc}") from exc
    token_nonce = payload.get("nonce") if isinstance(payload.get("nonce"), str) else ""
    if nonce and token_nonce != nonce:
        raise ValueError("id_token nonce")
    roles_raw = payload.get("roles")
    roles = [item for item in roles_raw if isinstance(item, str)] if isinstance(roles_raw, list) else []
    given = payload.get("given_name") if isinstance(payload.get("given_name"), str) else ""
    family = payload.get("family_name") if isinstance(payload.get("family_name"), str) else ""
    name_claim = payload.get("name") if isinstance(payload.get("name"), str) else ""
    name = name_claim if name_claim else f"{given} {family}".strip()
    exp = payload.get("exp") if isinstance(payload.get("exp"), int) else 0
    return Session(
        sub=payload.get("sub") if isinstance(payload.get("sub"), str) else "",
        email=payload.get("email") if isinstance(payload.get("email"), str) else "",
        given_name=given,
        family_name=family,
        name=name,
        roles=roles,
        exp=exp,
    )


def session_from(request: Request) -> Session | None:
    data = verify_payload(request.cookies.get(SESSION_COOKIE))
    if data is None:
        return None
    roles_raw = data.get("roles")
    roles = [item for item in roles_raw if isinstance(item, str)] if isinstance(roles_raw, list) else []
    try:
        exp = int(data.get("exp", 0))
    except (TypeError, ValueError):
        return None
    if exp < time.time():
        return None
    return Session(
        sub=str(data.get("sub", "")),
        email=str(data.get("email", "")),
        given_name=str(data.get("given_name", "")),
        family_name=str(data.get("family_name", "")),
        name=str(data.get("name", "")),
        roles=roles,
        exp=exp,
    )


def me_payload(session: Session) -> dict[str, object]:
    return {
        "sub": session.sub,
        "email": session.email,
        "given_name": session.given_name,
        "family_name": session.family_name,
        "name": session.name,
        "roles": session.roles,
    }


def _oidc_off() -> Response:
    return JSONResponse({"error": "oidc_disabled"}, status_code=404)


async def handle_login(_request: Request) -> Response:
    if not settings.oidc_enabled:
        return _oidc_off()
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    nonce = _b64url(secrets.token_bytes(16))
    state = _b64url(secrets.token_bytes(16))
    oidc = OidcState(verifier=verifier, nonce=nonce, state=state)
    try:
        doc = await discovery()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("oidc discovery failed: %s", exc)
        return Response("oidc discovery failed", status_code=502)
    authorize = doc.get("authorization_endpoint")
    if not isinstance(authorize, str) or not authorize:
        return Response("oidc authorization_endpoint missing", status_code=502)
    query = urlencode(
        {
            "client_id": settings.oidc_client_id,
            "redirect_uri": settings.oidc_redirect_uri,
            "response_type": "code",
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "audience": settings.oidc_client_id,
        }
    )
    response = RedirectResponse(f"{authorize}?{query}", status_code=302)
    _set_cookie(response, OIDC_COOKIE, sign_payload(asdict(oidc)), OIDC_COOKIE_TTL)
    return response


async def handle_callback(request: Request) -> Response:
    if not settings.oidc_enabled:
        return _oidc_off()
    code = request.query_params.get("code") or ""
    state = request.query_params.get("state") or ""
    if not code:
        return Response("missing code", status_code=400)
    oidc_data = verify_payload(request.cookies.get(OIDC_COOKIE))
    if oidc_data is None or oidc_data.get("state") != state:
        return Response("invalid state", status_code=400)
    verifier = oidc_data.get("verifier") if isinstance(oidc_data.get("verifier"), str) else ""
    nonce = oidc_data.get("nonce") if isinstance(oidc_data.get("nonce"), str) else ""
    try:
        doc = await discovery()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("oidc discovery failed: %s", exc)
        return Response("oidc discovery failed", status_code=502)
    token_endpoint = doc.get("token_endpoint")
    if not isinstance(token_endpoint, str) or not token_endpoint:
        return Response("oidc token_endpoint missing", status_code=502)
    basic = base64.b64encode(
        f"{settings.oidc_client_id}:{settings.oidc_client_secret}".encode()
    ).decode("ascii")
    try:
        token_res = await _http().post(
            token_endpoint,
            headers={
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": settings.oidc_redirect_uri,
                "code_verifier": verifier,
                "client_id": settings.oidc_client_id,
            },
        )
    except httpx.HTTPError as exc:
        logger.warning("oidc token exchange failed: %s", exc)
        return Response("token exchange failed", status_code=502)
    if token_res.status_code >= 400:
        return Response(f"token exchange failed: {token_res.text}", status_code=502)
    try:
        tokens = token_res.json()
    except ValueError:
        return Response("token exchange failed: invalid json", status_code=502)
    id_token = tokens.get("id_token") if isinstance(tokens, dict) else None
    if not isinstance(id_token, str):
        return Response("missing id_token", status_code=502)
    try:
        session = await verify_id_token(id_token, nonce)
    except (ValueError, InvalidTokenError) as exc:
        logger.warning("oidc id_token invalid: %s", exc)
        return Response(f"id_token invalid: {exc}", status_code=502)
    exp = min(session.exp, int(time.time()) + SESSION_TTL)
    session.exp = exp
    response = RedirectResponse("/", status_code=302)
    _set_cookie(response, SESSION_COOKIE, sign_payload(asdict(session)), SESSION_TTL)
    _clear_cookie(response, OIDC_COOKIE)
    return response


async def handle_logout(request: Request) -> Response:
    if not settings.oidc_enabled:
        return _oidc_off()
    session = session_from(request)
    cookies_target = RedirectResponse("/login", status_code=302)
    try:
        doc = await discovery()
    except (httpx.HTTPError, ValueError):
        doc = {}
    end_session = doc.get("end_session_endpoint") if isinstance(doc, dict) else None
    if isinstance(end_session, str) and end_session and session is not None:
        query = urlencode(
            {
                "client_id": settings.oidc_client_id,
                "post_logout_redirect_uri": settings.public_url,
            }
        )
        cookies_target = RedirectResponse(f"{end_session}?{query}", status_code=302)
    _clear_cookie(cookies_target, SESSION_COOKIE)
    _clear_cookie(cookies_target, OIDC_COOKIE)
    return cookies_target


class OidcGateMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not settings.oidc_enabled:
            return await call_next(request)
        path = request.url.path
        if _is_public(path):
            return await call_next(request)
        if session_from(request) is not None:
            return await call_next(request)
        if path.startswith("/api/"):
            return JSONResponse({"error": "unauthenticated"}, status_code=401)
        return RedirectResponse("/login", status_code=302)
