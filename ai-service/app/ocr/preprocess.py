"""Image validation + OCR preprocessing (grayscale → dark-mode inversion → upscale → CLAHE → denoise)."""

import io
import logging

import numpy as np
from PIL import Image, ImageFilter, ImageOps

logger = logging.getLogger(__name__)

try:  # OpenCV is optional; Pillow-only fallback keeps the service working without it.
    import cv2  # type: ignore[import-not-found]

    HAS_CV2 = True
except ImportError:  # pragma: no cover - depends on environment
    cv2 = None
    HAS_CV2 = False

MAGIC_SIGNATURES: tuple[tuple[str, bytes, int], ...] = (
    ("image/png", b"\x89PNG\r\n\x1a\n", 0),
    ("image/jpeg", b"\xff\xd8\xff", 0),
)

TARGET_MIN_WIDTH = 1400
MAX_UPSCALE = 3.0


class InvalidImageError(ValueError):
    pass


def detect_image_type(data: bytes) -> str | None:
    for mime, sig, offset in MAGIC_SIGNATURES:
        if data[offset : offset + len(sig)] == sig:
            return mime
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def load_image(data: bytes, max_pixels: int) -> Image.Image:
    """Decodes the image safely (decompression-bomb guard, EXIF orientation, RGB)."""
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        img = Image.open(io.BytesIO(data))
        if img.format not in {"PNG", "JPEG", "WEBP"}:
            raise InvalidImageError("Unsupported image format")
        img.load()
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise InvalidImageError("Image dimensions are too large") from exc
    except InvalidImageError:
        raise
    except Exception as exc:  # PIL raises many types for corrupt input
        raise InvalidImageError("Image could not be decoded") from exc
    img = ImageOps.exif_transpose(img)
    return img.convert("RGB")


DARK_MODE_LUMINANCE_THRESHOLD = 110.0


def mean_luminance(gray: Image.Image) -> float:
    return float(np.asarray(gray, dtype=np.float32).mean())


def auto_invert_dark_mode(gray: Image.Image) -> tuple[Image.Image, bool]:
    """Dark-mode screenshots (light text on a dark background) OCR poorly. If the grayscale image's mean
    luminance is below the threshold, invert it so Tesseract sees dark text on a light background."""
    if mean_luminance(gray) < DARK_MODE_LUMINANCE_THRESHOLD:
        return ImageOps.invert(gray), True
    return gray, False


def preprocess(img: Image.Image) -> tuple[Image.Image, float]:
    """Returns (processed grayscale image, scale factor relative to the original).

    Order matters: grayscale → dark-mode auto-inversion → upscale → CLAHE contrast → denoise.
    Inversion runs before CLAHE so contrast enhancement works on dark-text-on-light input.
    """
    gray = ImageOps.grayscale(img)
    gray, inverted = auto_invert_dark_mode(gray)
    if inverted:
        logger.debug("dark-mode screenshot detected; inverted before OCR")

    scale = 1.0
    if gray.width < TARGET_MIN_WIDTH:
        scale = min(MAX_UPSCALE, TARGET_MIN_WIDTH / max(gray.width, 1))
        gray = gray.resize((round(gray.width * scale), round(gray.height * scale)), Image.Resampling.LANCZOS)

    if HAS_CV2:
        arr = np.asarray(gray)
        clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
        arr = clahe.apply(arr)
        arr = cv2.medianBlur(arr, 3)
        processed = Image.fromarray(arr)
    else:
        processed = ImageOps.autocontrast(gray, cutoff=1).filter(ImageFilter.MedianFilter(3))

    return processed, scale
