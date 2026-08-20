"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass


@dataclass
class Settings:
    port: int
    max_upload_mb: int
    allowed_schema_hosts: tuple[re.Pattern[str], ...]
    schema_cache_ttl_min: int
    schema_cache_max_entries: int
    log_level: str
    static_dir: str
    fetch_timeout_seconds: float
    fetch_max_response_mb: int
    fetch_max_redirects: int
    cors_allow_origins: tuple[str, ...]
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    oidc_redirect_uri: str
    public_url: str
    cookie_secret: str

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def fetch_max_response_bytes(self) -> int:
        return self.fetch_max_response_mb * 1024 * 1024

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer)


def _parse_host_patterns(raw: str) -> tuple[re.Pattern[str], ...]:
    """ALLOWED_SCHEMA_HOSTS accepts one or more regexes, comma-separated."""
    if not raw.strip():
        return ()
    patterns = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            patterns.append(re.compile(part))
        except re.error as exc:
            raise ValueError(f"Invalid regex in ALLOWED_SCHEMA_HOSTS: {part!r}: {exc}") from exc
    return tuple(patterns)


def _parse_origins(raw: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in raw.split(",") if p.strip())


def _normalize_issuer(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    return value.rstrip("/") + "/"


def load_settings() -> Settings:
    oidc_issuer = _normalize_issuer(os.getenv("OIDC_ISSUER", ""))
    oidc_client_id = os.getenv("OIDC_CLIENT_ID", "").strip()
    oidc_client_secret = os.getenv("OIDC_CLIENT_SECRET", "").strip()
    oidc_redirect_uri = os.getenv("OIDC_REDIRECT_URI", "").strip()
    public_url = os.getenv("PUBLIC_URL", "").strip().rstrip("/")
    cookie_secret = os.getenv("COOKIE_SECRET", "").strip()
    if oidc_issuer:
        missing = [
            name
            for name, value in (
                ("OIDC_CLIENT_ID", oidc_client_id),
                ("OIDC_CLIENT_SECRET", oidc_client_secret),
                ("OIDC_REDIRECT_URI", oidc_redirect_uri),
                ("PUBLIC_URL", public_url),
                ("COOKIE_SECRET", cookie_secret),
            )
            if not value
        ]
        if missing:
            raise ValueError(f"OIDC_ISSUER is set; missing required OIDC settings: {', '.join(missing)}")
    return Settings(
        port=int(os.getenv("PORT", "8080")),
        max_upload_mb=int(os.getenv("MAX_UPLOAD_MB", "50")),
        allowed_schema_hosts=_parse_host_patterns(os.getenv("ALLOWED_SCHEMA_HOSTS", "")),
        schema_cache_ttl_min=int(os.getenv("SCHEMA_CACHE_TTL_MIN", "60")),
        schema_cache_max_entries=int(os.getenv("SCHEMA_CACHE_MAX_ENTRIES", "32")),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        static_dir=os.getenv("STATIC_DIR", "/app/static"),
        fetch_timeout_seconds=float(os.getenv("FETCH_TIMEOUT_SECONDS", "10")),
        fetch_max_response_mb=int(os.getenv("FETCH_MAX_RESPONSE_MB", "10")),
        fetch_max_redirects=int(os.getenv("FETCH_MAX_REDIRECTS", "3")),
        cors_allow_origins=_parse_origins(os.getenv("CORS_ALLOW_ORIGINS", "")),
        oidc_issuer=oidc_issuer,
        oidc_client_id=oidc_client_id,
        oidc_client_secret=oidc_client_secret,
        oidc_redirect_uri=oidc_redirect_uri,
        public_url=public_url,
        cookie_secret=cookie_secret,
    )


settings = load_settings()
