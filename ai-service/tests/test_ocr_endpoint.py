import json

import pytest
from PIL import Image

from app.ocr import engine
from app.ocr.engine import OcrOutput, RawLine
from app.ocr.preprocess import detect_image_type, preprocess
from tests.conftest import make_image

URL = "/api/v1/analyze/screenshot"

SCAM_LINES = [
    RawLine("bKash Alert", 93.0, 20, 10, 150, 20),
    RawLine("Your account will be BLOCKED within 2 hours.", 91.0, 20, 40, 360, 20),
    RawLine("Share the OTP 482913 sent to 01712345678", 88.0, 20, 70, 340, 20),
    RawLine("to verify: http://bkash-verify-secure.xyz/login", 86.0, 20, 100, 370, 20),
    RawLine("Thank you", 95.0, 20, 280, 80, 30),  # bottom-right edge, bbox must clamp to 1.0
]


def fake_output(lines=SCAM_LINES, confidence=90.0, name="tesseract") -> OcrOutput:
    return OcrOutput(engine=name, lines=list(lines), mean_confidence=confidence)


@pytest.fixture
def tesseract_ok(monkeypatch):
    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output())
    monkeypatch.setattr(engine, "run_easyocr", lambda img: None)


def post(client, auth, data: bytes, filename="shot.png", mime="image/png", policy: dict | None = None):
    form = {"policy": json.dumps(policy)} if policy is not None else {}
    return client.post(URL, files={"file": (filename, data, mime)}, data=form, headers=auth)


# ---------- Validation ----------


def test_requires_service_key(client, png_bytes) -> None:
    res = client.post(URL, files={"file": ("a.png", png_bytes, "image/png")})
    assert res.status_code == 401


def test_rejects_non_image_magic_bytes_even_if_labelled_png(client, auth) -> None:
    res = post(client, auth, b"%PDF-1.7\n%fake pdf content", filename="evil.png")
    assert res.status_code == 415


def test_rejects_svg_and_gif(client, auth) -> None:
    assert post(client, auth, b"<svg xmlns='http://www.w3.org/2000/svg'/>", "a.svg", "image/svg+xml").status_code == 415
    assert post(client, auth, b"GIF89a" + b"\x00" * 32, "a.gif", "image/gif").status_code == 415


def test_rejects_files_over_10mb(client, auth) -> None:
    big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (10 * 1024 * 1024)
    assert post(client, auth, big).status_code == 413


def test_rejects_corrupt_image_with_valid_magic(client, auth, tesseract_ok) -> None:
    assert post(client, auth, b"\x89PNG\r\n\x1a\n" + b"garbage" * 20).status_code == 415


def test_rejects_invalid_policy_json(client, auth, png_bytes, tesseract_ok) -> None:
    res = client.post(URL, files={"file": ("a.png", png_bytes, "image/png")}, data={"policy": "{not json"}, headers=auth)
    assert res.status_code == 422


def test_magic_byte_detection(png_bytes, jpeg_bytes, webp_bytes) -> None:
    assert detect_image_type(png_bytes) == "image/png"
    assert detect_image_type(jpeg_bytes) == "image/jpeg"
    assert detect_image_type(webp_bytes) == "image/webp"
    assert detect_image_type(b"GIF89a") is None


# ---------- OCR → analysis mapping (Tesseract mocked) ----------


@pytest.mark.parametrize("fixture_name,mime", [("png_bytes", "image/png"), ("jpeg_bytes", "image/jpeg"), ("webp_bytes", "image/webp")])
def test_accepts_png_jpg_webp(request, client, auth, tesseract_ok, fixture_name, mime) -> None:
    res = post(client, auth, request.getfixturevalue(fixture_name), mime=mime)
    assert res.status_code == 200, res.text


def test_screenshot_analysis_with_line_level_flags(client, auth, png_bytes, tesseract_ok) -> None:
    res = post(client, auth, png_bytes, policy={"blocklist": [], "allowlist": []})
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["verdict"] == "HIGH_RISK_SCAM"
    assert body["threat_category"] == "OTP_HARVESTING"
    ocr = body["ocr"]
    assert ocr["engine"] == "tesseract"
    assert (ocr["width"], ocr["height"]) == (400, 300)
    lines = ocr["lines"]
    assert len(lines) == len(SCAM_LINES)

    # Raw vs redacted transcript, aligned 1:1
    assert lines[2]["raw_text"] == "Share the OTP 482913 sent to 01712345678"
    assert lines[2]["sanitized_text"] == "Share the OTP [OTP_REDACTED] sent to [PHONE_REDACTED]"
    assert "482913" not in body["sanitized_text"]

    # Bounding boxes normalized to 0..1 relative to the original image
    assert lines[1]["bbox"] == {"x": 0.05, "y": pytest.approx(0.1333, abs=1e-4), "w": 0.9, "h": pytest.approx(0.0667, abs=1e-4)}
    for ln in lines:
        b = ln["bbox"]
        assert 0 <= b["x"] <= 1 and 0 <= b["y"] <= 1
        assert b["x"] + b["w"] <= 1.0001 and b["y"] + b["h"] <= 1.0001

    # Flags are mapped to the lines that triggered them
    assert "otp_harvesting" in lines[2]["flag_ids"]
    assert "account_threat" in lines[1]["flag_ids"]
    assert "artificial_urgency" in lines[1]["flag_ids"]
    assert "risky_tld" in lines[3]["flag_ids"]
    assert lines[4]["flag_ids"] == []
    flagged = {fid for ln in lines for fid in ln["flag_ids"]}
    assert flagged <= {f["id"] for f in body["red_flags"]}


def test_policy_toggles_apply_to_ocr(client, auth, png_bytes, tesseract_ok) -> None:
    res = post(client, auth, png_bytes, policy={"redaction": {"PHONE": False}})
    line = res.json()["ocr"]["lines"][2]
    assert line["sanitized_text"] == "Share the OTP [OTP_REDACTED] sent to 01712345678"


def test_blank_screenshot_is_safe(client, auth, png_bytes, monkeypatch) -> None:
    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output(lines=[], confidence=0.0))
    monkeypatch.setattr(engine, "run_easyocr", lambda img: None)
    body = post(client, auth, png_bytes).json()
    assert body["verdict"] == "SAFE"
    assert body["ocr"]["lines"] == []


# ---------- Engine selection ----------


def test_easyocr_fallback_used_when_tesseract_confidence_is_low(client, auth, png_bytes, monkeypatch) -> None:
    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output(confidence=52.0))
    monkeypatch.setattr(engine, "run_easyocr", lambda img: fake_output(confidence=91.0, name="easyocr"))
    body = post(client, auth, png_bytes).json()
    assert body["ocr"]["engine"] == "easyocr"
    assert body["ocr"]["mean_confidence"] == 91.0


def test_tesseract_kept_when_fallback_not_installed(client, auth, png_bytes, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output(confidence=52.0))
    monkeypatch.setattr(engine, "run_easyocr", lambda img: calls.append(1))  # returns None (not installed)
    body = post(client, auth, png_bytes).json()
    assert calls == [1]
    assert body["ocr"]["engine"] == "tesseract"


def test_fallback_not_attempted_when_confidence_is_high(client, auth, png_bytes, monkeypatch) -> None:
    def boom(img):
        raise AssertionError("easyocr should not run")

    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output(confidence=90.0))
    monkeypatch.setattr(engine, "run_easyocr", boom)
    assert post(client, auth, png_bytes).status_code == 200


def test_returns_503_when_no_engine_available(client, auth, png_bytes, monkeypatch) -> None:
    monkeypatch.setattr(engine, "tesseract_available", lambda: False)
    monkeypatch.setattr(engine, "run_easyocr", lambda img: None)
    assert post(client, auth, png_bytes).status_code == 503


# ---------- Preprocessing ----------


def test_preprocess_upscales_small_images_and_inverts_dark_mode() -> None:
    dark = Image.new("RGB", (350, 200), (20, 20, 20))
    processed, scale = preprocess(dark)
    assert scale > 1
    assert processed.width == round(350 * scale)
    assert processed.mode == "L"
    # inverted: mostly light pixels now
    assert sum(processed.getdata()) / (processed.width * processed.height) > 128


def test_preprocess_keeps_large_images_at_scale_1() -> None:
    _, scale = preprocess(Image.new("RGB", (1600, 900), "white"))
    assert scale == 1.0


@pytest.mark.skipif(not engine.tesseract_available(), reason="Tesseract binary not installed")
def test_real_tesseract_reads_rendered_text() -> None:  # pragma: no cover - environment dependent
    from PIL import ImageDraw, ImageFont

    img = Image.new("RGB", (900, 120), "white")
    ImageDraw.Draw(img).text((20, 30), "Share the OTP now", fill="black", font=ImageFont.load_default(size=40))
    import io

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    out, _ = engine.recognize(buf.getvalue())
    assert "OTP" in " ".join(ln.text for ln in out.lines)


def test_make_image_helper_formats() -> None:
    assert make_image("PNG")[:8] == b"\x89PNG\r\n\x1a\n"


# ---------- Dark-mode auto-inversion & Bangladesh MFS fake-receipt screenshots ----------

from PIL import ImageOps  # noqa: E402

from app.ocr.preprocess import DARK_MODE_LUMINANCE_THRESHOLD, auto_invert_dark_mode, mean_luminance  # noqa: E402

MFS_SCREENSHOT_LINES = [
    RawLine("Texting with 01955-049533 (SMS/MMS)", 92.0, 40, 20, 620, 30),
    RawLine("Cash In Tk 19,500.00 from 01955049533", 90.0, 40, 120, 600, 30),
    RawLine("successful. Fee Tk 0.00. Balance Tk", 91.0, 40, 160, 600, 30),
    RawLine("19,500.00. TrxID DGG3FV8PJF at.", 89.0, 40, 200, 560, 30),
    RawLine("Download App: https://bkash/8app", 88.0, 40, 240, 540, 30),
]


def _dark_bubble(width: int = 700, height: int = 300) -> Image.Image:
    from PIL import ImageDraw

    img = Image.new("RGB", (width, height), (18, 18, 18))  # dark-mode background
    draw = ImageDraw.Draw(img)
    draw.rectangle([40, 100, 300, 140], fill=(235, 235, 235))  # light "text" block
    return img


def test_dark_mode_image_is_inverted_before_ocr() -> None:
    gray = ImageOps.grayscale(_dark_bubble())
    assert mean_luminance(gray) < DARK_MODE_LUMINANCE_THRESHOLD
    inverted, did_invert = auto_invert_dark_mode(gray)
    assert did_invert is True
    assert mean_luminance(inverted) > 128  # now a light background
    # the light text block became dark and the dark background became light
    assert inverted.getpixel((100, 120)) < 60 and inverted.getpixel((500, 250)) > 200


def test_light_mode_image_is_not_inverted() -> None:
    gray = ImageOps.grayscale(Image.new("RGB", (400, 300), (250, 250, 250)))
    same, did_invert = auto_invert_dark_mode(gray)
    assert did_invert is False and same is gray


def test_preprocess_outputs_dark_text_on_light_for_dark_screenshots() -> None:
    processed, scale = preprocess(_dark_bubble())
    sx, sy = round(100 * scale), round(120 * scale)
    bg = processed.getpixel((round(500 * scale), round(250 * scale)))
    assert processed.getpixel((sx, sy)) < bg  # text darker than background after full preprocessing


def test_mfs_fake_receipt_screenshot_is_high_risk(client, auth, png_bytes, monkeypatch) -> None:
    monkeypatch.setattr(engine, "tesseract_available", lambda: True)
    monkeypatch.setattr(engine, "run_tesseract", lambda img, scale: fake_output(lines=MFS_SCREENSHOT_LINES, confidence=90.0))
    monkeypatch.setattr(engine, "run_easyocr", lambda img: None)
    body = post(client, auth, png_bytes).json()

    assert body["risk_score"] >= 70
    assert body["verdict"] == "HIGH_RISK_SCAM"
    assert body["threat_category"] == "FINANCIAL_WALLET_FRAUD"
    lines = body["ocr"]["lines"]
    assert lines[0]["sanitized_text"] == "Texting with [PHONE_REDACTED] (SMS/MMS)"
    assert lines[1]["sanitized_text"] == "Cash In Tk 19,500.00 from [PHONE_REDACTED]"
    assert "mfs_fake_receipt" in lines[1]["flag_ids"]
    assert "malformed_brand_url" in lines[4]["flag_ids"]
    assert "01955" not in str(body["sanitized_text"])


@pytest.mark.skipif(not engine.tesseract_available(), reason="Tesseract binary not installed")
def test_real_ocr_on_dark_mode_mfs_scam_screenshot(client, auth) -> None:  # pragma: no cover - needs Tesseract
    import io

    from PIL import ImageDraw, ImageFont

    try:
        font = ImageFont.truetype("arial.ttf", 30)
    except OSError:
        font = ImageFont.load_default(size=30)
    img = Image.new("RGB", (760, 420), (0, 0, 0))  # dark mode
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([20, 70, 740, 400], radius=24, fill=(38, 38, 40))
    texts = ["Texting with 01955-049533 (SMS/MMS)"] + [ln.text for ln in MFS_SCREENSHOT_LINES[1:]]
    draw.text((40, 20), texts[0], font=font, fill=(200, 200, 200))
    for i, t in enumerate(texts[1:]):
        draw.text((40, 100 + i * 60), t, font=font, fill=(240, 240, 240))
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    res = post(client, auth, buf.getvalue())
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ocr"]["engine"] == "tesseract"
    assert body["verdict"] == "HIGH_RISK_SCAM", body["sanitized_text"]
    assert body["threat_category"] == "FINANCIAL_WALLET_FRAUD"
    assert "[PHONE_REDACTED]" in body["sanitized_text"] and "01955" not in body["sanitized_text"]
