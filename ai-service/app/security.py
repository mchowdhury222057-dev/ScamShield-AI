import hmac

from fastapi import Header, HTTPException, status

from app.config import get_settings


async def require_internal_key(
    x_internal_service_key: str | None = Header(default=None, alias="X-Internal-Service-Key"),
) -> None:
    """Only the backend may call this service. Constant-time comparison of the shared secret."""
    expected = get_settings().internal_service_key
    if not x_internal_service_key or not hmac.compare_digest(
        x_internal_service_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing internal service key")
