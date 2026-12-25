FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PROXY_PORT=8080 \
    UI_PORT=8088

RUN pip install --no-cache-dir "cryptography>=50,<51" "pypdf>=7,<8"

WORKDIR /app
COPY app.py paperless.py recording.py LICENSE COMMERCIAL.md /app/
COPY web /app/web

VOLUME ["/data"]
EXPOSE 8080 8088

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ['UI_PORT'],timeout=2)"

ENTRYPOINT ["python", "/app/app.py"]
