FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS runtime
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY app.py .
RUN mkdir -p /data
ENV PYTHONDONTWRITEBYTECODE=1 LAB_DB=/data/casefile.db
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]

FROM runtime AS before
ENV LAB_MODE=before
LABEL org.opencontainers.image.title="Casefile vulnerable API" \
      org.opencontainers.image.description="Intentionally vulnerable synthetic API for the Casefile security exam lab"

FROM runtime AS after
ENV LAB_MODE=after
LABEL org.opencontainers.image.title="Casefile hardened API" \
      org.opencontainers.image.description="Hardened synthetic API for the Casefile security exam lab"
