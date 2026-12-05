
from functools import lru_cache
import json
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    database_url: str = ""

    oneid_issuer_url: str = "http://localhost:8000"

    oneid_allowed_origins: str = (
        "http://localhost:8000,"
        "http://127.0.0.1:8000,"
        "http://localhost:5500,"
        "http://127.0.0.1:5500,"
        "http://localhost:5501,"
        "http://127.0.0.1:5501,"
        "http://localhost:5502,"
        "http://127.0.0.1:5502,"
        "http://localhost:5503,"
        "http://127.0.0.1:5503"
    )

    oneid_jwt_secret: str = "local-only-change-me"

    oneid_bootstrap_admin_username: str = ""

    oneid_client_redirect_uris: str = (
        '{"fakepress":["http://localhost:5500/","http://127.0.0.1:5500/"],'
        '"inkvoid":["http://localhost:5501/","http://127.0.0.1:5501/"],'
        '"pigsty":["http://localhost:5502/","http://127.0.0.1:5502/"],'
        '"nova":["http://localhost:5503/login.html","http://127.0.0.1:5503/login.html"]}'
    )

    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        extra="ignore",
    )

    @property
    def allowed_origins(self) -> list[str]:
        origins = [
            origin.strip()
            for origin in self.oneid_allowed_origins.split(",")
            if origin.strip()
        ]
        for extra in ("https://axis-seven-eta.vercel.app", "https://atelier-wiki.onrender.com", "http://localhost:3100", "http://127.0.0.1:3100"):
            if extra not in origins:
                origins.append(extra)
        return origins

    @property
    def client_redirect_uris(self) -> dict[str, list[str]]:
        try:
            value = json.loads(self.oneid_client_redirect_uris)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "ONEID_CLIENT_REDIRECT_URIS must be a JSON object."
            ) from exc

        if not isinstance(value, dict) or any(
            not isinstance(items, list) for items in value.values()
        ):
            raise ValueError(
                "ONEID_CLIENT_REDIRECT_URIS must map client IDs "
                "to redirect URI lists."
            )

        merged = {
            str(client): [str(uri) for uri in uris]
            for client, uris in value.items()
        }
        builtin_uris = {
            "assembly": [
                "https://assembly-lovat.vercel.app/",
                "https://assembly-lovat.vercel.app",
                "http://localhost:3010/",
                "http://127.0.0.1:3010/",
            ],
            "citizen-pass": [
                "https://citizen-pass-beryl.vercel.app/",
                "https://citizen-pass-beryl.vercel.app",
                "http://localhost:3015/",
                "http://127.0.0.1:3015/",
            ],
            "cadastre": [
                "https://cadastre-delta.vercel.app/",
                "https://cadastre-delta.vercel.app",
                "http://localhost:3018/",
                "http://127.0.0.1:3018/",
            ],
            "chiaro": [
                "https://chiaro-kappa.vercel.app/",
                "https://chiaro-kappa.vercel.app",
                "http://localhost:3017/",
                "http://127.0.0.1:3017/",
            ],
            "prison": [
                "https://prison-gold.vercel.app/",
                "https://prison-gold.vercel.app",
                "http://localhost:3022/",
                "http://127.0.0.1:3022/",
            ],
            "curia": [
                "https://curia-sigma.vercel.app/",
                "https://curia-sigma.vercel.app",
                "http://localhost:3025/",
                "http://127.0.0.1:3025/",
            ],
            "veritas": [
                "https://veritas-beta-nine.vercel.app/",
                "https://veritas-beta-nine.vercel.app",
                "http://localhost:3028/",
                "http://127.0.0.1:3028/",
            ],
            "axis": [
                "https://axis-seven-eta.vercel.app/",
                "https://axis-seven-eta.vercel.app",
                "http://localhost:3100/",
                "http://127.0.0.1:3100/",
            ],
            "atelier-wiki": [
                "https://atelier-wiki.onrender.com/login/oneid/callback",
                "http://localhost:3000/login/oneid/callback",
            ],
        }
        for cid, ulist in builtin_uris.items():
            cur = merged.setdefault(cid, [])
            for u in ulist:
                if u not in cur:
                    cur.append(u)
        return merged


@lru_cache
def get_settings() -> Settings:
    return Settings()
