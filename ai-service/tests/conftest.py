import io
import os

# Must be set before the app (and its settings) are imported.
os.environ["INTERNAL_SERVICE_KEY"] = "test-internal-key-0123456789"
os.environ["ADVISOR_LLM_API_KEY"] = ""
os.environ["ENABLE_DOCS"] = "true"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image  # noqa: E402

from app.main import app  # noqa: E402

AUTH = {"X-Internal-Service-Key": os.environ["INTERNAL_SERVICE_KEY"]}


@pytest.fixture(scope="session")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def auth() -> dict[str, str]:
    return dict(AUTH)


def make_image(fmt: str, size: tuple[int, int] = (400, 300), color: str = "white") -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format=fmt)
    return buf.getvalue()


@pytest.fixture(scope="session")
def png_bytes() -> bytes:
    return make_image("PNG")


@pytest.fixture(scope="session")
def jpeg_bytes() -> bytes:
    return make_image("JPEG")


@pytest.fixture(scope="session")
def webp_bytes() -> bytes:
    return make_image("WEBP")
