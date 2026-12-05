from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi import Request
from fastapi.responses import JSONResponse

from app.api.auth import router as auth_router
from app.config import get_settings
from app.database import get_connection
from ipaddress import ip_address

ROOT_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = ROOT_DIR / "frontend"

app = FastAPI(title="ONEID", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)
app.include_router(auth_router)

@app.middleware("http")
async def enforce_ip_bans(request: Request, call_next):
    # Render's edge proxy supplies the verified client address in this header.
    raw_ip = request.headers.get("cf-connecting-ip")
    if not raw_ip:
        raw_ip = request.headers.get("true-client-ip")
    if not raw_ip:
        raw_ip = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()

    try:
        client_ip = str(ip_address(raw_ip)) if raw_ip else None
    except ValueError:
        client_ip = None

    if client_ip and request.url.path != "/health":
        try:
            with get_connection() as conn:
                ban = conn.execute(
                    """
                    SELECT reason
                    FROM oneid_ip_bans
                    WHERE ip_address = %s::inet
                      AND (expires_at IS NULL OR expires_at > NOW())
                    """,
                    (client_ip,),
                ).fetchone()
            if ban:
                return JSONResponse(
                    status_code=403,
                    content={"detail": ban["reason"] or "이 IP 주소의 접속이 차단되었습니다."},
                )
        except Exception as exc:
            # Keep static pages and health checks available if the ban lookup fails.
            print(f"IP ban lookup failed: {type(exc).__name__}")

    return await call_next(request)






@app.on_event("startup")
def on_startup():
    try:
        initialize_database()
    except Exception as e:
        print(f"Database init error: {e}")

@app.middleware("http")
async def check_ip_block(request, call_next):
    # Check if request has admin token - admins bypass IP block
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token:
            try:
                from jose import jwt
                from app.config import get_settings
                from app.database import get_connection
                settings = get_settings()
                payload = jwt.decode(
                    token,
                    settings.oneid_jwt_secret,
                    algorithms=["HS256"],
                    issuer=settings.oneid_issuer_url,
                    options={"verify_aud": False},
                )
                if payload.get("role") == "admin":
                    return await call_next(request)
            except Exception:
                pass

    # Get client IP
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        client_ip = forwarded.split(",")[0].strip()
    else:
        client_ip = request.client.host if request.client else "127.0.0.1"
    # Allow login endpoint to bypass IP block (so admin can always log in)
    if request.url.path == "/api/auth/login":
        return await call_next(request)

    # Check if IP is blocked (check full IP and /24 prefix)
    try:
        from app.database import get_connection
        # Ensure tables exist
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
        with get_connection() as conn:
            # Check exact IP
            row = conn.execute(
                "SELECT 1 FROM oneid_ip_blocks WHERE ip_prefix = %s",
                (client_ip,),
            ).fetchone()
            if row:
                from fastapi.responses import JSONResponse
                return JSONResponse(
                    status_code=403,
                    content={"detail": "접근이 차단된 IP입니다."},
                )
            # Check /24 prefix
            parts = client_ip.split(".")
            if len(parts) == 4:
                prefix = ".".join(parts[:3]) + ".0/24"
                row = conn.execute(
                    "SELECT 1 FROM oneid_ip_blocks WHERE ip_prefix = %s",
                    (prefix,),
                ).fetchone()
                if row:
                    from fastapi.responses import JSONResponse
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "접근이 차단된 IP입니다."},
                    )
    except Exception:
        pass  # Don't block on DB errors

    return await call_next(request)

@app.middleware("http")
async def no_cache_static(request, call_next):
    response = await call_next(request)
    if request.url.path.endswith((".html", ".js", ".css")) or request.url.path == "/":
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "oneid"}


if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")

