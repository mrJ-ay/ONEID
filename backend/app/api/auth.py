from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Header, HTTPException, Request, status
from jose import JWTError, jwt
from pydantic import BaseModel, Field, IPvAnyAddress
from pwdlib import PasswordHash

from app.config import get_settings
from app.database import get_connection


def _ensure_tables():
    """Ensure all required tables exist (lazy init for serverless)."""
    try:
        from app.database import get_connection
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS oneid_ip_blocks (
                        ip_prefix TEXT PRIMARY KEY,
                        reason TEXT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        blocked_by TEXT
                    )
                """)
                cur.execute("""
                    ALTER TABLE oneid_users
                    ADD COLUMN IF NOT EXISTS last_ip TEXT
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS oneid_notices (
                        id BIGSERIAL PRIMARY KEY,
                        title TEXT NOT NULL,
                        body TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        created_by TEXT
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS oneid_clients (
                        client_id TEXT PRIMARY KEY,
                        app_name TEXT NOT NULL,
                        owner_user_id TEXT NOT NULL,
                        redirect_uris JSONB NOT NULL DEFAULT '[]'::jsonb,
                        api_key_hash TEXT NOT NULL,
                        api_key_prefix TEXT NOT NULL,
                        is_active BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
    except Exception:
        pass

router = APIRouter(prefix="/api")
settings = get_settings()
password_hash = PasswordHash.recommended()


# --------------------------------------------------
# Request models
# --------------------------------------------------

class RegisterInput(BaseModel):
    username: str = Field(min_length=2, max_length=32)
    nickname: str = Field(min_length=1, max_length=20)
    password: str = Field(min_length=8, max_length=128)


class LoginInput(BaseModel):
    username: str = Field(min_length=2, max_length=32)
    password: str = Field(min_length=1, max_length=128)


class RoleInput(BaseModel):
    role: Literal["user", "admin"]


class NicknameInput(BaseModel):
    nickname: str = Field(min_length=1, max_length=20)


NICKNAME_COOLDOWN = timedelta(days=3)


class OAuthAuthorizeInput(BaseModel):
    client_id: str = Field(min_length=2, max_length=64)
    redirect_uri: str = Field(min_length=1, max_length=2048)
    code_challenge: str = Field(min_length=43, max_length=128)
    state: str = Field(min_length=16, max_length=256)


class OAuthTokenInput(BaseModel):
    client_id: str
    redirect_uri: str
    code: str
    code_verifier: str = Field(min_length=43, max_length=128)


class GlobalSuspensionInput(BaseModel):
    suspended: bool
    reason: str | None = Field(default=None, max_length=500)


class SiteSuspensionInput(BaseModel):
    suspended: bool
    reason: str | None = Field(default=None, max_length=500)


class IPBanInput(BaseModel):
    ip_address: IPvAnyAddress
    reason: str | None = Field(default=None, max_length=500)
    expires_in_hours: int | None = Field(default=None, ge=1, le=8760)


class NoticeInput(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=2000)


class ClientCreateInput(BaseModel):
    client_id: str = Field(min_length=2, max_length=64)
    app_name: str = Field(min_length=1, max_length=80)
    redirect_uris: list[str] = Field(min_length=1, max_length=20)


class ClientUpdateInput(BaseModel):
    app_name: str | None = Field(default=None, min_length=1, max_length=80)
    redirect_uris: list[str] | None = Field(default=None, min_length=1, max_length=20)
    is_active: bool | None = None


class TokenVerifyInput(BaseModel):
    token: str = Field(min_length=1, max_length=4096)


# --------------------------------------------------
# Utilities
# --------------------------------------------------

def normalize_username(value: str) -> str:
    return value.strip().casefold()


def _client_ip(request_ip: str | None) -> str:
    """Extract a usable IP prefix from a request IP or X-Forwarded-For header."""
    if not request_ip:
        return "127.0.0.1"
    # Handle X-Forwarded-For style (comma-separated)
    ip = request_ip.split(",")[0].strip()
    if not ip:
        return "127.0.0.1"
    # For IPv4, use /24 prefix (first 3 octets)
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return ip


def is_ip_blocked(ip_prefix: str) -> bool:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM oneid_ip_blocks WHERE ip_prefix = %s",
            (ip_prefix,),
        ).fetchone()
    return bool(row)


def validate_username(value: str) -> str:
    username = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", username):
        raise HTTPException(
            status_code=422,
            detail="사용자 이름은 2~32자로 입력해주세요.",
        )
    return username


def public_user(row: Any) -> dict[str, Any]:
    role = row["role"]
    changed_at = row.get("nickname_changed_at") if isinstance(row, dict) else getattr(row, "nickname_changed_at", None)
    next_change_at = (changed_at + NICKNAME_COOLDOWN).isoformat() if changed_at else None
    return {
        "id": row["user_id"],
        "username": row["username"],
        "nickname": row["nickname"],
        "role": role,
        "is_admin": role == "admin",
        "nickname_changed_at": changed_at.isoformat() if changed_at else None,
        "nickname_next_change_at": next_change_at,
    }


def get_user(user_id: str) -> dict[str, Any] | None:
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM oneid_users WHERE user_id = %s",
            (user_id,),
        ).fetchone()


def ensure_account_active(user_id: str) -> dict[str, Any]:
    row = get_user(user_id)

    if not row:
        raise HTTPException(status_code=401, detail="계정을 찾을 수 없습니다.")

    if row["global_suspended"]:
        raise HTTPException(
            status_code=403,
            detail=row["suspension_reason"] or "계정이 정지되었습니다.",
        )

    return row


def ensure_site_active(user_id: str, client_id: str) -> None:
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT reason
            FROM oneid_site_suspensions
            WHERE user_id = %s AND client_id = %s
            """,
            (user_id, client_id),
        ).fetchone()

    if row:
        raise HTTPException(
            status_code=403,
            detail=row["reason"] or "계정이 정지되었습니다.",
        )


def issue_access_token(user_id: str) -> str:
    # Look up user role
    role = "user"
    try:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT role FROM oneid_users WHERE user_id = %s",
                (user_id,),
            ).fetchone()
            if row:
                role = row["role"]
    except Exception:
        pass
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": user_id,
            "iss": settings.oneid_issuer_url,
            "iat": now,
            "exp": now + timedelta(hours=2),
            "mode": "oneid",
            "role": role,
        },
        settings.oneid_jwt_secret,
        algorithm="HS256",
    )


def issue_sso_token(user_id: str, client_id: str) -> str:
    role = "user"
    try:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT role FROM oneid_users WHERE user_id = %s",
                (user_id,),
            ).fetchone()
            if row:
                role = row["role"]
    except Exception:
        pass
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": user_id,
            "iss": settings.oneid_issuer_url,
            "aud": "oneid-sites",
            "iat": now,
            "exp": now + timedelta(hours=2),
            "mode": "sso",
            "client_id": client_id,
            "role": role,
        },
        settings.oneid_jwt_secret,
        algorithm="HS256",
    )


def user_from_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.oneid_jwt_secret,
            algorithms=["HS256"],
            issuer=settings.oneid_issuer_url,
            options={"verify_aud": False},
        )
    except JWTError as exc:
        raise HTTPException(
            status_code=401,
            detail="로그인이 만료되었거나 토큰이 유효하지 않습니다.",
        ) from exc

    mode = payload.get("mode")
    user_id = payload.get("sub")

    if not user_id or mode not in ("oneid", "sso"):
        raise HTTPException(status_code=401, detail="유효하지 않은 로그인 토큰입니다.")

    row = ensure_account_active(str(user_id))

    if mode == "sso":
        if payload.get("aud") != "oneid-sites":
            raise HTTPException(status_code=401, detail="유효하지 않은 로그인 토큰입니다.")

        client_id = payload.get("client_id")
        if not client_id:
            raise HTTPException(status_code=401, detail="유효하지 않은 로그인 토큰입니다.")

        ensure_site_active(str(user_id), str(client_id))

    return public_user(row)


def require_user(authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="로그인이 필요합니다.")

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="로그인이 필요합니다.")

    return user_from_access_token(token)


def require_admin(authorization: str | None) -> dict[str, Any]:
    user = require_user(authorization)

    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="관리자만 접근할 수 있습니다.")

    return user


def _normalize_uri(uri: str) -> str:
    parts = urlsplit(uri.strip())
    netloc = parts.netloc.lower()
    if netloc.startswith("127.0.0.1:"):
        netloc = "localhost:" + netloc.split(":", 1)[1]
    elif netloc == "127.0.0.1":
        netloc = "localhost"
    path = parts.path
    if path.endswith("/index.html"):
        path = path[:-10]
    path = path.rstrip("/")
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _uri_matches(candidate: str, allowed_list: list[str]) -> bool:
    if candidate in allowed_list:
        return True
    norm_cand = _normalize_uri(candidate)
    return any(_normalize_uri(item) == norm_cand for item in allowed_list)


def validated_redirect_uri(client_id: str, redirect_uri: str) -> str:
    cid = client_id.strip().lower()
    allowed = list(settings.client_redirect_uris.get(cid, []))

    try:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT redirect_uris FROM oneid_clients WHERE client_id = %s AND is_active = TRUE",
                (cid,),
            ).fetchone()
            if row:
                raw_uris = row["redirect_uris"]
                if isinstance(raw_uris, str):
                    raw_uris = json.loads(raw_uris)
                if isinstance(raw_uris, list):
                    allowed.extend(str(u) for u in raw_uris)
    except Exception:
        pass

    if not _uri_matches(redirect_uri, allowed):
        print("OAUTH REDIRECT CHECK FAILED")
        print("CLIENT_ID:", repr(cid))
        print("REDIRECT_URI:", repr(redirect_uri))
        print("ALLOWED_URIS:", repr(allowed))

        raise HTTPException(
            status_code=400,
            detail=f"잘못된 리다이렉트 주소입니다. (client_id={cid}, redirect_uri={redirect_uri})",
        )

    return redirect_uri


def add_query(uri: str, values: dict[str, str]) -> str:
    parts = urlsplit(uri)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(values)

    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
    )


# --------------------------------------------------
# Public configuration
# --------------------------------------------------

@router.get("/public-config")
def public_config() -> dict[str, str]:
    return {"auth_mode": "neon"}


# --------------------------------------------------
# Registration
# --------------------------------------------------

@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterInput) -> dict[str, Any]:
    username = validate_username(payload.username)
    normalized = normalize_username(username)
    nickname = payload.nickname.strip()

    if not nickname:
        raise HTTPException(status_code=422, detail="닉네임을 입력해주세요.")

    user_id = str(uuid.uuid4())

    is_bootstrap_admin = (
        bool(settings.oneid_bootstrap_admin_username)
        and normalized
        == normalize_username(settings.oneid_bootstrap_admin_username)
    )

    with get_connection() as conn:
        existing = conn.execute(
            """
            SELECT 1 FROM oneid_users
            WHERE username_normalized = %s
            """,
            (normalized,),
        ).fetchone()

        if existing:
            raise HTTPException(status_code=409, detail="이미 사용 중인 닉네임입니다.")

        # The configured bootstrap username is the only way to assign
        # the initial administrator role during registration.
        role = "user"
        if is_bootstrap_admin:
            admin_exists = conn.execute(
                "SELECT 1 FROM oneid_users WHERE role = 'admin' LIMIT 1"
            ).fetchone()
            if not admin_exists:
                role = "admin"

        try:
            row = conn.execute(
                """
                INSERT INTO oneid_users (
                    user_id, username, username_normalized,
                    nickname, password_hash, role
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    user_id,
                    username,
                    normalized,
                    nickname,
                    password_hash.hash(payload.password),
                    role,
                ),
            ).fetchone()
        except Exception as exc:
            # PostgreSQL unique constraints also protect against
            # simultaneous registration attempts.
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(
                    status_code=409,
                    detail="이미 사용 중인 닉네임입니다.",
                ) from exc
            raise

    return {
        "message": "ONEID 계정 생성이 완료되었습니다. 로그인해 주세요.",
        "user": public_user(row),
        "auth_mode": "neon",
    }


# --------------------------------------------------
# Login
# --------------------------------------------------

@router.post("/auth/login")
def login(payload: LoginInput, request: Request) -> dict[str, Any]:
    _ensure_tables()
    normalized = normalize_username(payload.username)

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM oneid_users
            WHERE username_normalized = %s
            """,
            (normalized,),
        ).fetchone()

    if not row or not password_hash.verify(payload.password, row["password_hash"]):
        raise HTTPException(
            status_code=401,
            detail="이메일 또는 비밀번호가 올바르지 않습니다.",
        )

    if row["global_suspended"]:
        raise HTTPException(
            status_code=403,
            detail=row["suspension_reason"] or "계정이 정지되었습니다.",
        )

    # Block login when the client IP is blocked (admins may still sign in)
    client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if not client_ip:
        client_ip = request.client.host if request.client else None
    if client_ip and row.get("role") != "admin":
        if is_ip_blocked(_client_ip(client_ip)):
            raise HTTPException(status_code=403, detail="접근이 차단된 IP입니다.")
    if client_ip:
        with get_connection() as conn:
            conn.execute(
                "UPDATE oneid_users SET last_ip = %s, updated_at = NOW() WHERE user_id = %s",
                (client_ip, row["user_id"]),
            )

    return {
        "access_token": issue_access_token(row["user_id"]),
        "refresh_token": "",
        "token_type": "bearer",
        "expires_in": 7200,
        "user": public_user(row),
        "auth_mode": "neon",
    }


@router.get("/auth/me")
def me(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    return require_user(authorization)


@router.patch("/auth/nickname")
def update_nickname(
    payload: NicknameInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    user = require_user(authorization)
    new_nickname = payload.nickname.strip()
    if not new_nickname or len(new_nickname) > 20:
        raise HTTPException(status_code=422, detail="닉네임은 1~20자로 입력해주세요.")

    now = datetime.now(timezone.utc)

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM oneid_users WHERE user_id = %s FOR UPDATE",
            (user["id"],),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")

        if row["nickname"] == new_nickname:
            raise HTTPException(status_code=400, detail="이미 사용 중인 닉네임입니다.")

        changed_at = row.get("nickname_changed_at")
        if changed_at is not None:
            if changed_at.tzinfo is None:
                changed_at = changed_at.replace(tzinfo=timezone.utc)
            next_allowed = changed_at + NICKNAME_COOLDOWN
            if now < next_allowed:
                rem = int((next_allowed - now).total_seconds())
                days = rem // 86400
                hours = (rem % 86400) // 3600
                mins = max(1, (rem % 3600) // 60)
                parts = []
                if days:
                    parts.append(f"{days}일")
                if hours:
                    parts.append(f"{hours}시간")
                if not days and mins:
                    parts.append(f"{mins}분")
                raise HTTPException(
                    status_code=429,
                    detail=f"닉네임은 3일에 한 번만 변경할 수 있습니다. (남은 시간: {rem}일 {hours}시간 {mins}분)",
                )

        updated = conn.execute(
            """
            UPDATE oneid_users
            SET nickname = %s,
                nickname_changed_at = %s,
                updated_at = %s
            WHERE user_id = %s
            RETURNING *
            """,
            (new_nickname, now, now, user["id"]),
        ).fetchone()

    return {
        "message": "닉네임이 변경되었습니다.",
        "user": public_user(updated),
    }


# --------------------------------------------------
# OAuth / PKCE
# --------------------------------------------------

@router.post("/oauth/authorize")
def oauth_authorize(
    payload: OAuthAuthorizeInput,
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    user = require_user(authorization)
    redirect_uri = validated_redirect_uri(payload.client_id, payload.redirect_uri)

    ensure_account_active(user["id"])
    ensure_site_active(user["id"], payload.client_id)

    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", payload.code_challenge):
        raise HTTPException(status_code=400, detail="PKCE code challenge가 올바르지 않습니다.")

    code = secrets.token_urlsafe(32)
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=2)

    with get_connection() as conn:
        conn.execute(
            "DELETE FROM oneid_oauth_codes WHERE expires_at <= NOW()"
        )
        conn.execute(
            """
            INSERT INTO oneid_oauth_codes (
                code_hash, user_id, client_id, redirect_uri,
                code_challenge, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                code_hash,
                user["id"],
                payload.client_id,
                redirect_uri,
                payload.code_challenge,
                expires_at,
            ),
        )

    return {
        "redirect_uri": add_query(
            redirect_uri,
            {"code": code, "state": payload.state},
        )
    }


@router.post("/oauth/token")
def oauth_token(payload: OAuthTokenInput) -> dict[str, Any]:
    redirect_uri = validated_redirect_uri(payload.client_id, payload.redirect_uri)

    if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", payload.code_verifier):
        raise HTTPException(status_code=400, detail="PKCE code verifier가 올바르지 않습니다.")

    expected_challenge = (
        base64.urlsafe_b64encode(
            hashlib.sha256(payload.code_verifier.encode("ascii")).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )

    code_hash = hashlib.sha256(payload.code.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)

    # Atomic DELETE ... RETURNING makes the authorization code single-use.
    # Invalid challenges do not consume a code.
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT user_id, code_challenge
            FROM oneid_oauth_codes
            WHERE code_hash = %s
              AND client_id = %s
              AND redirect_uri = %s
              AND expires_at > %s
            FOR UPDATE
            """,
            (code_hash, payload.client_id, redirect_uri, now),
        ).fetchone()

        if not row or not secrets.compare_digest(
            row["code_challenge"], expected_challenge
        ):
            raise HTTPException(
                status_code=400,
                detail="인증 코드가 만료되었거나 유효하지 않습니다.",
            )

        conn.execute(
            "DELETE FROM oneid_oauth_codes WHERE code_hash = %s",
            (code_hash,),
        )

    user_row = ensure_account_active(row["user_id"])
    ensure_site_active(row["user_id"], payload.client_id)

    token = issue_sso_token(row["user_id"], payload.client_id)

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": 7200,
        "user": public_user(user_row),
    }


# --------------------------------------------------
# Admin: user list and roles
# --------------------------------------------------

@router.get("/admin/users")
def admin_users(
    authorization: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    _ensure_tables()
    require_admin(authorization)

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT user_id, username, nickname, role,
                   global_suspended, suspension_reason,
                   created_at, updated_at
            FROM oneid_users
            ORDER BY created_at DESC
            """
        ).fetchall()

        suspensions = conn.execute(
            """
            SELECT user_id, client_id, reason, created_at
            FROM oneid_site_suspensions
            ORDER BY created_at DESC
            """
        ).fetchall()

    sites_by_user: dict[str, list[dict[str, Any]]] = {}
    for suspension in suspensions:
        sites_by_user.setdefault(suspension["user_id"], []).append(
            {
                "client_id": suspension["client_id"],
                "reason": suspension["reason"],
                "created_at": suspension["created_at"],
            }
        )

    result = []
    for row in rows:
        item = public_user(row)
        item.update(
            {
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "global_suspended": row["global_suspended"],
                "suspension_reason": row["suspension_reason"],
                "site_suspensions": sites_by_user.get(row["user_id"], []),
            }
        )
        result.append(item)

    return result


@router.patch("/admin/users/{user_id}/role")
def set_user_role(
    user_id: str,
    payload: RoleInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)

    if user_id == admin["id"]:
        raise HTTPException(
            status_code=409,
            detail="본인은 권한을 변경할 수 없습니다.",
        )

    with get_connection() as conn:
        target = conn.execute(
            "SELECT user_id, role FROM oneid_users WHERE user_id = %s FOR UPDATE",
            (user_id,),
        ).fetchone()

        if not target:
            raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")

        if target["role"] == "admin" and payload.role == "user":
            admin_count = conn.execute(
                "SELECT COUNT(*) AS count FROM oneid_users WHERE role = 'admin'"
            ).fetchone()["count"]

            if admin_count <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="마지막 관리자는 권한을 변경할 수 없습니다.",
                )

        conn.execute(
            """
            UPDATE oneid_users
            SET role = %s, updated_at = NOW()
            WHERE user_id = %s
            """,
            (payload.role, user_id),
        )

    return {
        "id": user_id,
        "role": payload.role,
        "is_admin": payload.role == "admin",
    }


# --------------------------------------------------
# Admin: global suspension
# --------------------------------------------------

@router.patch("/admin/users/{user_id}/suspension")
def set_global_suspension(
    user_id: str,
    payload: GlobalSuspensionInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)

    if user_id == admin["id"] and payload.suspended:
        raise HTTPException(
            status_code=409,
            detail="본인은 정지할 수 없습니다.",
        )

    with get_connection() as conn:
        row = conn.execute(
            "SELECT user_id FROM oneid_users WHERE user_id = %s",
            (user_id,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")

        conn.execute(
            """
            UPDATE oneid_users
            SET global_suspended = %s,
                suspension_reason = %s,
                updated_at = NOW()
            WHERE user_id = %s
            """,
            (
                payload.suspended,
                payload.reason if payload.suspended else None,
                user_id,
            ),
        )

    return {
        "id": user_id,
        "global_suspended": payload.suspended,
        "reason": payload.reason if payload.suspended else None,
    }


# --------------------------------------------------
# Admin: per-site suspension
# --------------------------------------------------

@router.patch("/admin/users/{user_id}/site-suspensions/{client_id}")
def set_site_suspension(
    user_id: str,
    client_id: str,
    payload: SiteSuspensionInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    require_admin(authorization)

    if client_id not in settings.client_redirect_uris:
        raise HTTPException(status_code=404, detail="지원되지 않는 클라이언트입니다.")

    with get_connection() as conn:
        row = conn.execute(
            "SELECT user_id FROM oneid_users WHERE user_id = %s",
            (user_id,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")

        if payload.suspended:
            conn.execute(
                """
                INSERT INTO oneid_site_suspensions (user_id, client_id, reason)
                VALUES (%s, %s, %s)
                ON CONFLICT (user_id, client_id)
                DO UPDATE SET reason = EXCLUDED.reason,
                              created_at = NOW()
                """,
                (user_id, client_id, payload.reason),
            )
        else:
            conn.execute(
                """
                DELETE FROM oneid_site_suspensions
                WHERE user_id = %s AND client_id = %s
                """,
                (user_id, client_id),
            )

    return {
        "id": user_id,
        "client_id": client_id,
        "suspended": payload.suspended,
        "reason": payload.reason if payload.suspended else None,
    }


# --------------------------------------------------
# Admin: global suspension by nickname
# --------------------------------------------------

@router.patch("/admin/users/by-nickname/{nickname}/suspension")
def set_global_suspension_by_nickname(
    nickname: str,
    payload: GlobalSuspensionInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)

    target_nickname = nickname.strip()
    if not target_nickname:
        raise HTTPException(status_code=422, detail="닉네임을 입력해주세요.")

    with get_connection() as conn:
        row = conn.execute(
            "SELECT user_id FROM oneid_users WHERE nickname = %s",
            (target_nickname,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="해당 닉네임의 계정을 찾을 수 없습니다.")

        user_id = row["user_id"]

        if user_id == admin["id"] and payload.suspended:
            raise HTTPException(
                status_code=409,
                detail="본인은 정지할 수 없습니다.",
            )

        conn.execute(
            """
            UPDATE oneid_users
            SET global_suspended = %s,
                suspension_reason = %s,
                updated_at = NOW()
            WHERE user_id = %s
            """,
            (
                payload.suspended,
                payload.reason if payload.suspended else None,
                user_id,
            ),
        )

    return {
        "id": user_id,
        "nickname": target_nickname,
        "global_suspended": payload.suspended,
        "reason": payload.reason if payload.suspended else None,
    }


# --------------------------------------------------
# Admin: per-site suspension by nickname
# --------------------------------------------------

@router.patch("/admin/users/by-nickname/{nickname}/site-suspensions/{client_id}")
def set_site_suspension_by_nickname(
    nickname: str,
    client_id: str,
    payload: SiteSuspensionInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    require_admin(authorization)

    target_nickname = nickname.strip()
    if not target_nickname:
        raise HTTPException(status_code=422, detail="닉네임을 입력해주세요.")

    if client_id not in settings.client_redirect_uris:
        raise HTTPException(status_code=404, detail="지원되지 않는 클라이언트입니다.")

    with get_connection() as conn:
        row = conn.execute(
            "SELECT user_id FROM oneid_users WHERE nickname = %s",
            (target_nickname,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="해당 닉네임의 계정을 찾을 수 없습니다.")

        user_id = row["user_id"]

        if payload.suspended:
            conn.execute(
                """
                INSERT INTO oneid_site_suspensions (user_id, client_id, reason)
                VALUES (%s, %s, %s)
                ON CONFLICT (user_id, client_id)
                DO UPDATE SET reason = EXCLUDED.reason,
                              created_at = NOW()
                """,
                (user_id, client_id, payload.reason),
            )
        else:
            conn.execute(
                """
                DELETE FROM oneid_site_suspensions
                WHERE user_id = %s AND client_id = %s
                """,
                (user_id, client_id),
            )

    return {
        "id": user_id,
        "nickname": target_nickname,
        "client_id": client_id,
        "suspended": payload.suspended,
        "reason": payload.reason if payload.suspended else None,
    }



# --------------------------------------------------
# Admin: IP blocking
# --------------------------------------------------

class IPBlockInput(BaseModel):
    ip_prefix: str = Field(min_length=3, max_length=64)
    reason: str | None = Field(default=None, max_length=500)


class NicknameIPBlockInput(BaseModel):
    nickname: str = Field(min_length=1, max_length=32)
    reason: str | None = Field(default=None, max_length=500)
    block: bool = True


@router.get("/admin/ip-blocks")
def list_ip_blocks(
    authorization: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    _ensure_tables()
    require_admin(authorization)

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT ip_prefix, reason, created_at, blocked_by
            FROM oneid_ip_blocks
            ORDER BY created_at DESC
            """
        ).fetchall()

    return [
        {
            "ip_prefix": row["ip_prefix"],
            "reason": row["reason"],
            "created_at": row["created_at"],
            "blocked_by": row["blocked_by"],
        }
        for row in rows
    ]


@router.post("/admin/ip-blocks", status_code=status.HTTP_201_CREATED)
def block_ip(
    payload: IPBlockInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)

    ip_prefix = payload.ip_prefix.strip()

    # Prevent self-blocking
    with get_connection() as conn:
        admin_row = conn.execute(
            "SELECT last_ip FROM oneid_users WHERE user_id = %s",
            (admin["id"],),
        ).fetchone()
    admin_ip = admin_row.get("last_ip") if admin_row else None
    if admin_ip:
        admin_parts = admin_ip.split(".")
        admin_prefix = ".".join(admin_parts[:3]) + ".0/24" if len(admin_parts) == 4 else admin_ip
        if ip_prefix == admin_ip or ip_prefix == admin_prefix:
            raise HTTPException(
                status_code=409,
                detail="자기 자신의 IP는 차단할 수 없습니다.",
            )
    if not ip_prefix:
        raise HTTPException(status_code=422, detail="IP 주소를 입력해주세요.")

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO oneid_ip_blocks (ip_prefix, reason, blocked_by)
            VALUES (%s, %s, %s)
            ON CONFLICT (ip_prefix) DO UPDATE
            SET reason = EXCLUDED.reason,
                created_at = NOW(),
                blocked_by = EXCLUDED.blocked_by
            """,
            (ip_prefix, payload.reason, admin["id"]),
        )

    return {
        "ip_prefix": ip_prefix,
        "reason": payload.reason,
        "blocked": True,
    }


@router.post("/admin/ip-blocks/by-nickname")
def block_ip_by_nickname(
    payload: NicknameIPBlockInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Block (or unblock) the /24 IP range a nickname last signed in from."""
    _ensure_tables()
    admin = require_admin(authorization)

    target = payload.nickname.strip().lstrip("@")
    if not target:
        raise HTTPException(status_code=422, detail="닉네임을 입력해주세요.")

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT user_id, nickname, last_ip
            FROM oneid_users
            WHERE nickname = %s OR username = %s OR username_normalized = %s
            """,
            (target, target, normalize_username(target)),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="해당 닉네임의 계정을 찾을 수 없습니다.")

        last_ip = (row.get("last_ip") or "").strip()
        if not last_ip:
            raise HTTPException(
                status_code=404,
                detail="이 계정은 아직 로그인 기록이 없어 IP를 알 수 없습니다.",
            )

        ip_prefix = _client_ip(last_ip)

        if payload.block:
            admin_row = conn.execute(
                "SELECT last_ip FROM oneid_users WHERE user_id = %s",
                (admin["id"],),
            ).fetchone()
            admin_ip = (admin_row.get("last_ip") or "") if admin_row else ""
            if admin_ip and _client_ip(admin_ip) == ip_prefix:
                raise HTTPException(
                    status_code=409,
                    detail="자기 자신의 IP 대역은 차단할 수 없습니다.",
                )

            conn.execute(
                """
                INSERT INTO oneid_ip_blocks (ip_prefix, reason, blocked_by)
                VALUES (%s, %s, %s)
                ON CONFLICT (ip_prefix) DO UPDATE
                SET reason = EXCLUDED.reason,
                    created_at = NOW(),
                    blocked_by = EXCLUDED.blocked_by
                """,
                (ip_prefix, payload.reason, admin["id"]),
            )
        else:
            conn.execute(
                "DELETE FROM oneid_ip_blocks WHERE ip_prefix = %s",
                (ip_prefix,),
            )

    return {
        "nickname": row["nickname"],
        "ip_prefix": ip_prefix,
        "blocked": payload.block,
        "reason": payload.reason if payload.block else None,
    }


@router.delete("/admin/ip-blocks/{ip_prefix:path}")
def unblock_ip(
    ip_prefix: str,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    require_admin(authorization)

    target = ip_prefix.strip()
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM oneid_ip_blocks WHERE ip_prefix = %s",
            (target,),
        )

    return {
        "ip_prefix": target,
        "blocked": False,
    }


# --------------------------------------------------
# Admin: unified block (IP or nickname)
# --------------------------------------------------

class UnifiedBlockInput(BaseModel):
    target: str = Field(min_length=1, max_length=64)
    reason: str | None = Field(default=None, max_length=500)
    block: bool = True


@router.post("/admin/block")
def unified_block(
    payload: UnifiedBlockInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)
    target = payload.target.strip()

    if not target:
        raise HTTPException(status_code=422, detail="IP 주소를 입력해주세요.")

    # Check if target looks like an IP address
    import re
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}(\.\d{1,3})?$")
    if ip_pattern.match(target):
        # Block by IP
        ip_prefix = target
        with get_connection() as conn:
            if payload.block:
                conn.execute(
                    """
                    INSERT INTO oneid_ip_blocks (ip_prefix, reason, blocked_by)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (ip_prefix) DO UPDATE
                    SET reason = EXCLUDED.reason,
                        created_at = NOW(),
                        blocked_by = EXCLUDED.blocked_by
                    """,
                    (ip_prefix, payload.reason, admin["id"]),
                )
            else:
                conn.execute(
                    "DELETE FROM oneid_ip_blocks WHERE ip_prefix = %s",
                    (ip_prefix,),
                )
        return {
            "target": target,
            "type": "ip",
            "blocked": payload.block,
            "reason": payload.reason if payload.block else None,
        }

    # Otherwise treat as nickname
    with get_connection() as conn:
        row = conn.execute(
            "SELECT user_id, last_ip FROM oneid_users WHERE nickname = %s OR username = %s",
            (target, target),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="해당 닉네임의 계정을 찾을 수 없습니다.")

        user_id = row["user_id"]

        if user_id == admin["id"] and payload.block:
            raise HTTPException(
                status_code=409,
                detail="자기 자신의 계정은 차단할 수 없습니다.",
            )

        # Suspend the account only. IP blocking is a separate admin action.
        conn.execute(
            """
            UPDATE oneid_users
            SET global_suspended = %s,
                suspension_reason = %s,
                updated_at = NOW()
            WHERE user_id = %s
            """,
            (
                payload.block,
                payload.reason if payload.block else None,
                user_id,
            ),
        )

    return {
        "target": target,
        "type": "nickname",
        "blocked": payload.block,
        "reason": payload.reason if payload.block else None,
    }




# --------------------------------------------------
# Admin: multi-account detection
# --------------------------------------------------

@router.get("/admin/multi-accounts")
def detect_multi_accounts(
    authorization: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    _ensure_tables()
    require_admin(authorization)

    with get_connection() as conn:
        # Find IPs shared by multiple accounts
        rows = conn.execute(
            """
            SELECT last_ip, COUNT(*) AS account_count
            FROM oneid_users
            WHERE last_ip IS NOT NULL AND last_ip != ''
            GROUP BY last_ip
            HAVING COUNT(*) > 1
            ORDER BY account_count DESC
            """
        ).fetchall()

        result = []
        for row in rows:
            ip = row["last_ip"]
            # Get all users with this IP
            users = conn.execute(
                """
                SELECT user_id, username, nickname, role, global_suspended, created_at
                FROM oneid_users
                WHERE last_ip = %s
                ORDER BY created_at ASC
                """,
                (ip,),
            ).fetchall()

            result.append({
                "ip": ip,
                "account_count": row["account_count"],
                "users": [
                    {
                        "id": u["user_id"],
                        "username": u["username"],
                        "nickname": u["nickname"],
                        "role": u["role"],
                        "global_suspended": u["global_suspended"],
                        "created_at": u["created_at"],
                    }
                    for u in users
                ],
            })

    return result


@router.get("/admin/similar-names")
def detect_similar_names(
    authorization: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    _ensure_tables()
    require_admin(authorization)

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT user_id, username, nickname
            FROM oneid_users
            ORDER BY created_at ASC
            """
        ).fetchall()

    # Find similar usernames/nicknames
    from difflib import SequenceMatcher
    result = []
    seen = set()
    for i, a in enumerate(rows):
        for b in rows[i+1:]:
            # Compare usernames
            username_sim = SequenceMatcher(None, a["username"].lower(), b["username"].lower()).ratio()
            nickname_sim = SequenceMatcher(None, a["nickname"].lower(), b["nickname"].lower()).ratio()
            if username_sim > 0.7 or nickname_sim > 0.7:
                key = tuple(sorted([a["user_id"], b["user_id"]]))
                if key in seen:
                    continue
                seen.add(key)
                result.append({
                    "similarity": round(max(username_sim, nickname_sim), 2),
                    "user_a": {
                        "id": a["user_id"],
                        "username": a["username"],
                        "nickname": a["nickname"],
                    },
                    "user_b": {
                        "id": b["user_id"],
                        "username": b["username"],
                        "nickname": b["nickname"],
                    },
                })

    result.sort(key=lambda x: x["similarity"], reverse=True)
    return result[:50]

@router.get("/admin/sites")
def admin_sites(
    authorization: str | None = Header(default=None),
) -> list[str]:
    _ensure_tables()
    require_admin(authorization)
    return list(settings.client_redirect_uris.keys())


# --------------------------------------------------
# Admin: IP bans
# --------------------------------------------------

@router.get("/admin/ip-bans")
def admin_ip_bans(
    authorization: str | None = Header(default=None),
) -> list[dict[str, Any]]:
    require_admin(authorization)
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT ip_address::text AS ip_address, reason, created_by,
                   created_at, expires_at
            FROM oneid_ip_bans
            WHERE expires_at IS NULL OR expires_at > NOW()
            ORDER BY created_at DESC
            """
        ).fetchall()
    return rows


@router.post("/admin/ip-bans", status_code=status.HTTP_201_CREATED)
def create_ip_ban(
    payload: IPBanInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    admin = require_admin(authorization)
    ip = str(payload.ip_address)
    reason = payload.reason.strip() if payload.reason else None
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=payload.expires_in_hours)
        if payload.expires_in_hours is not None
        else None
    )
    with get_connection() as conn:
        row = conn.execute(
            """
            INSERT INTO oneid_ip_bans
                (ip_address, reason, created_by, expires_at)
            VALUES (%s::inet, %s, %s, %s)
            ON CONFLICT (ip_address) DO UPDATE
            SET reason = EXCLUDED.reason,
                created_by = EXCLUDED.created_by,
                created_at = NOW(),
                expires_at = EXCLUDED.expires_at
            RETURNING ip_address::text AS ip_address, reason, created_by,
                      created_at, expires_at
            """,
            (ip, reason, admin["username"], expires_at),
        ).fetchone()
    return row


@router.delete("/admin/ip-bans")
def delete_ip_ban(
    ip_address: IPvAnyAddress,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    require_admin(authorization)
    with get_connection() as conn:
        row = conn.execute(
            """
            DELETE FROM oneid_ip_bans
            WHERE ip_address = %s::inet
            RETURNING ip_address::text AS ip_address
            """,
            (str(ip_address),),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="차단된 IP를 찾을 수 없습니다.")
    return {"ip_address": row["ip_address"], "deleted": True}


@router.delete("/admin/users/{user_id}")
def delete_user(
    user_id: str,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)
    if user_id == admin["id"]:
        raise HTTPException(
            status_code=409,
            detail="본인은 계정을 삭제할 수 없습니다.",
        )
    with get_connection() as conn:
        target = conn.execute(
            "SELECT user_id, role FROM oneid_users WHERE user_id = %s FOR UPDATE",
            (user_id,),
        ).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")
        if target["role"] == "admin":
            admin_count = conn.execute(
                "SELECT COUNT(*) AS count FROM oneid_users WHERE role = 'admin'"
            ).fetchone()["count"]
            if admin_count <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="마지막 관리자는 삭제할 수 없습니다.",
                )
        conn.execute("DELETE FROM oneid_site_suspensions WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM oneid_oauth_codes WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM oneid_users WHERE user_id = %s", (user_id,))
    return {"id": user_id, "deleted": True}


@router.get("/notices")
def list_notices() -> list[dict[str, Any]]:
    _ensure_tables()
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, title, body, created_at
            FROM oneid_notices
            ORDER BY created_at DESC
            LIMIT 20
            """
        ).fetchall()
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "body": r["body"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


@router.post("/admin/notices", status_code=status.HTTP_201_CREATED)
def create_notice(
    payload: NoticeInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    admin = require_admin(authorization)

    with get_connection() as conn:
        row = conn.execute(
            """
            INSERT INTO oneid_notices (title, body, created_by)
            VALUES (%s, %s, %s)
            RETURNING id, title, body, created_at
            """,
            (payload.title.strip(), payload.body.strip(), admin["id"]),
        ).fetchone()

    return {
        "id": row["id"],
        "title": row["title"],
        "body": row["body"],
        "created_at": row["created_at"],
        "created_by": admin["id"],
    }


@router.delete("/admin/notices/{notice_id}")
def delete_notice(
    notice_id: int,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    require_admin(authorization)

    with get_connection() as conn:
        conn.execute("DELETE FROM oneid_notices WHERE id = %s", (notice_id,))

    return {"id": notice_id, "deleted": True}


# --------------------------------------------------
# Developer API Platform (Dynamic Clients & v1 Verify)
# --------------------------------------------------

def _normalize_client_id(value: str) -> str:
    slug = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,62}", slug):
        raise HTTPException(
            status_code=400,
            detail="client_id는 영문 소문자, 숫자, -, _ 조합 2~63자여야 합니다.",
        )
    return slug


def _clean_redirect_uris(uris: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in uris:
        u = str(raw).strip()
        if not u:
            continue
        parsed = urlsplit(u)
        scheme = (parsed.scheme or "").lower()
        if scheme in ("javascript", "data", "vbscript", "file") or not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
            raise HTTPException(
                status_code=400,
                detail=f"허용되지 않는 Redirect URI 스킴입니다: {u}",
            )
        if scheme in ("http", "https") and not parsed.netloc:
            raise HTTPException(
                status_code=400,
                detail=f"올바른 Redirect URI가 아닙니다: {u}",
            )
        if u not in cleaned:
            cleaned.append(u)
    if not cleaned:
        raise HTTPException(status_code=400, detail="최소 1개의 Redirect URI가 필요합니다.")
    return cleaned


def _generate_api_key() -> tuple[str, str, str]:
    raw_key = f"oneid_live_{secrets.token_urlsafe(24)}"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    key_prefix = raw_key[:16] + "..."
    return raw_key, key_hash, key_prefix


@router.get("/v1/clients/{client_id}/public")
def get_public_client_info(client_id: str) -> dict[str, Any]:
    _ensure_tables()
    if client_id in settings.client_redirect_uris:
        return {"client_id": client_id, "app_name": client_id.upper(), "builtin": True}
    with get_connection() as conn:
        row = conn.execute(
            "SELECT client_id, app_name, is_active FROM oneid_clients WHERE client_id = %s",
            (client_id,),
        ).fetchone()
    if not row or not row["is_active"]:
        raise HTTPException(status_code=404, detail="등록되지 않았거나 비활성화된 앱입니다.")
    return {"client_id": row["client_id"], "app_name": row["app_name"], "builtin": False}


@router.get("/dev/clients")
def list_dev_clients(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)

    with get_connection() as conn:
        if user["is_admin"]:
            rows = conn.execute(
                """
                SELECT client_id, app_name, owner_user_id, redirect_uris, api_key_prefix, is_active, created_at
                FROM oneid_clients
                ORDER BY created_at DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT client_id, app_name, owner_user_id, redirect_uris, api_key_prefix, is_active, created_at
                FROM oneid_clients
                WHERE owner_user_id = %s
                ORDER BY created_at DESC
                """,
                (user["id"],),
            ).fetchall()

    return {
        "clients": [
            {
                "client_id": r["client_id"],
                "app_name": r["app_name"],
                "owner_user_id": r["owner_user_id"],
                "redirect_uris": r["redirect_uris"] or [],
                "api_key_prefix": r["api_key_prefix"],
                "is_active": r["is_active"],
                "created_at": r["created_at"],
            }
            for r in rows
        ],
        "builtin_count": len(settings.client_redirect_uris),
    }


@router.post("/dev/clients", status_code=status.HTTP_201_CREATED)
def create_dev_client(
    payload: ClientCreateInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)

    cid = _normalize_client_id(payload.client_id)
    if cid in settings.client_redirect_uris:
        raise HTTPException(status_code=409, detail="이미 내장된 client_id입니다.")

    uris = _clean_redirect_uris(payload.redirect_uris)
    raw_key, key_hash, key_prefix = _generate_api_key()

    with get_connection() as conn:
        exists = conn.execute("SELECT 1 FROM oneid_clients WHERE client_id = %s", (cid,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="이미 등록된 client_id입니다.")
        row = conn.execute(
            """
            INSERT INTO oneid_clients (client_id, app_name, owner_user_id, redirect_uris, api_key_hash, api_key_prefix)
            VALUES (%s, %s, %s, %s::jsonb, %s, %s)
            RETURNING client_id, app_name, owner_user_id, redirect_uris, api_key_prefix, is_active, created_at
            """,
            (cid, payload.app_name.strip(), user["id"], json.dumps(uris), key_hash, key_prefix),
        ).fetchone()

    return {
        "client_id": row["client_id"],
        "app_name": row["app_name"],
        "redirect_uris": row["redirect_uris"] or [],
        "api_key": raw_key,
        "api_key_prefix": row["api_key_prefix"],
        "is_active": row["is_active"],
        "created_at": row["created_at"],
    }


def _get_owned_client(conn, client_id: str, user: dict[str, Any]) -> dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM oneid_clients WHERE client_id = %s",
        (client_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="앱을 찾을 수 없습니다.")
    if row["owner_user_id"] != user["id"] and not user["is_admin"]:
        raise HTTPException(status_code=403, detail="해당 앱에 대한 권한이 없습니다.")
    return row


@router.patch("/dev/clients/{client_id}")
def update_dev_client(
    client_id: str,
    payload: ClientUpdateInput,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)

    with get_connection() as conn:
        row = _get_owned_client(conn, client_id, user)
        new_name = payload.app_name.strip() if payload.app_name is not None else row["app_name"]
        new_uris = _clean_redirect_uris(payload.redirect_uris) if payload.redirect_uris is not None else row["redirect_uris"]
        new_active = payload.is_active if payload.is_active is not None else row["is_active"]

        updated = conn.execute(
            """
            UPDATE oneid_clients
            SET app_name = %s, redirect_uris = %s::jsonb, is_active = %s
            WHERE client_id = %s
            RETURNING client_id, app_name, redirect_uris, api_key_prefix, is_active, created_at
            """,
            (new_name, json.dumps(new_uris), new_active, client_id),
        ).fetchone()

    return {
        "client_id": updated["client_id"],
        "app_name": updated["app_name"],
        "redirect_uris": updated["redirect_uris"] or [],
        "api_key_prefix": updated["api_key_prefix"],
        "is_active": updated["is_active"],
        "created_at": updated["created_at"],
    }


@router.post("/dev/clients/{client_id}/rotate-key")
def rotate_dev_client_key(
    client_id: str,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)
    raw_key, key_hash, key_prefix = _generate_api_key()

    with get_connection() as conn:
        _get_owned_client(conn, client_id, user)
        conn.execute(
            "UPDATE oneid_clients SET api_key_hash = %s, api_key_prefix = %s WHERE client_id = %s",
            (key_hash, key_prefix, client_id),
        )

    return {"client_id": client_id, "api_key": raw_key, "api_key_prefix": key_prefix}


@router.delete("/dev/clients/{client_id}")
def delete_dev_client(
    client_id: str,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)

    with get_connection() as conn:
        _get_owned_client(conn, client_id, user)
        conn.execute("DELETE FROM oneid_clients WHERE client_id = %s", (client_id,))

    return {"client_id": client_id, "deleted": True}


@router.get("/v1/userinfo")
def v1_userinfo(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    _ensure_tables()
    user = require_user(authorization)
    return {"ok": True, "user": user}


@router.post("/v1/token/verify")
def v1_token_verify(
    payload: TokenVerifyInput,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    _ensure_tables()
    if x_api_key:
        key_hash = hashlib.sha256(x_api_key.strip().encode("utf-8")).hexdigest()
        with get_connection() as conn:
            client_row = conn.execute(
                "SELECT client_id, is_active FROM oneid_clients WHERE api_key_hash = %s",
                (key_hash,),
            ).fetchone()
        if not client_row or not client_row["is_active"]:
            raise HTTPException(status_code=401, detail="유효하지 않거나 비활성화된 API Key입니다.")

    try:
        user = user_from_access_token(payload.token.strip())
        return {"valid": True, "user": user}
    except HTTPException as exc:
        return {"valid": False, "detail": exc.detail}

