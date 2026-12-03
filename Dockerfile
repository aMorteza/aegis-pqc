# Base pinned by multi-arch index digest (linux/amd64 + linux/arm64). Bump tag and digest together:
#   docker buildx imagetools inspect python:3.12-slim-bookworm
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AEGIS_HOME=/home/aegis/.aegis
RUN useradd --create-home --uid 10001 aegis
WORKDIR /aegis
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegis/ aegis/
COPY tools/ tools/
COPY examples/ examples/
USER aegis
ENTRYPOINT ["python", "-m", "aegis"]
CMD ["scan", "examples/vuln-sample", "--out", "/tmp/aegis-report"]
