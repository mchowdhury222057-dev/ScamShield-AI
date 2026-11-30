# syntax=docker/dockerfile:1.7
FROM python:3.11-slim

# Tesseract OCR engine + English data; libglib for OpenCV (headless)
RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng libglib2.0-0 \
 && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt
# Optional EasyOCR fallback (adds PyTorch, ~2 GB): docker compose build --build-arg WITH_EASYOCR=1 ai-service
ARG WITH_EASYOCR=0
COPY requirements-ocr-extra.txt ./
RUN if [ "$WITH_EASYOCR" = "1" ]; then pip install -r requirements-ocr-extra.txt; fi

COPY app ./app
# Rebuild the spam classifier with this image's scikit-learn so the pickle always matches the runtime version
RUN python -m app.ml.train --quiet
RUN useradd --create-home --uid 10001 scamshield
USER scamshield

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers"]
