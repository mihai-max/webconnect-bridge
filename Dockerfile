FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PROXY_PORT=8080 \
    UI_PORT=8088

RUN pip install --no-cache-dir "cryptography>=42,<45"

WORKDIR /app
COPY app.py /app/app.py

VOLUME ["/data"]
EXPOSE 8080 8088

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8088/status.json',timeout=2).status==200 else 1)"

ENTRYPOINT ["python", "/app/app.py"]
