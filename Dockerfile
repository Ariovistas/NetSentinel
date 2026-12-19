# NetSentinel server and web console. Small, non-root, no build tools in the final image.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
LABEL org.opencontainers.image.title="NetSentinel" \
      org.opencontainers.image.description="Passive, coverage-aware network observability with explainable detections" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETSENTINEL_HOME=/data
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin netsentinel \
    && mkdir -p /data && chown netsentinel /data
USER netsentinel
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8027
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8027/readyz', timeout=2).status == 200 else 1)"
# The container binds 0.0.0.0 inside its own network namespace; publish the port on 127.0.0.1 only
# (see docker-compose.yml) or put TLS in front before exposing it further.
CMD ["sh", "-c", "netsentinel demo --if-empty && exec netsentinel serve --host 0.0.0.0 --port 8027 --allow-remote"]
