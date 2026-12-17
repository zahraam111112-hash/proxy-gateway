# Multi-stage build: download cores, build the Go test engine (embedded
# xray-core), build the Python wheel and its tiny dependency set in
# throw-away builders, then ship only the runtime pieces.
FROM golang:1.26 AS gobuilder

WORKDIR /gosrc
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxgate-go .

FROM python:3.12-slim-bookworm AS builder

ARG SINGBOX_VERSION=1.14.9
ARG XRAY_VERSION=26.11.9
ARG TARGETARCH=amd64

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates tar gzip unzip \
    && rm -rf /var/lib/apt/lists/*

# Both the .deb and the tarball are published; the tarball keeps this a
# single-file install with no package manager residue.
RUN set -eux; \
    mkdir -p /out/bin; \
    arch="${TARGETARCH}"; \
    case "$arch" in amd64) sb=amd64 ;; arm64) sb=arm64 ;; *) sb=amd64 ;; esac; \
    url="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${sb}.tar.gz"; \
    curl -fsSL "$url" -o /tmp/sing-box.tar.gz; \
    tar -xzf /tmp/sing-box.tar.gz -C /tmp; \
    install -m 0755 "/tmp/sing-box-${SINGBOX_VERSION}-linux-${sb}/sing-box" /out/bin/sing-box; \
    rm -rf /tmp/sing-box*; \
    /out/bin/sing-box version

# Two cores on purpose: Xray carries xhttp/splithttp/kcp/tcp+http obfuscation,
# sing-box carries hysteria2/tuic. Neither covers the other's half, and a
# gateway with one core silently drops the configs only the other can run.
RUN set -eux; \
    arch="${TARGETARCH}"; \
    case "$arch" in arm64) xa=arm64-v8a ;; *) xa=64 ;; esac; \
    url="https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-${xa}.zip"; \
    curl -fsSL "$url" -o /tmp/xray.zip; \
    unzip -q /tmp/xray.zip -d /tmp/xray; \
    install -m 0755 /tmp/xray/xray /out/bin/xray; \
    rm -rf /tmp/xray*; \
    /out/bin/xray version

WORKDIR /build
COPY pyproject.toml sources.yaml ./
COPY proxgate ./proxgate
COPY assets ./assets
RUN pip install --no-cache-dir --no-compile --target /out/site .

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SING_BOX_BIN=/usr/local/bin/sing-box \
    XRAY_BIN=/usr/local/bin/xray \
    PROXGATE_GO_TESTER=/usr/local/bin/proxgate-go \
    PROXGATE_DEFAULT_CONFIG=/app/sources.yaml

# Only CA certificates are needed at runtime (TLS to feeds, proxies, GitHub).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/bin/sing-box /usr/local/bin/sing-box
COPY --from=builder /out/bin/xray /usr/local/bin/xray
COPY --from=gobuilder /out/proxgate-go /usr/local/bin/proxgate-go
COPY --from=builder /out/site /usr/local/lib/python3.12/site-packages
COPY --from=builder /build/sources.yaml /app/sources.yaml
COPY --from=builder /build/assets /app/assets

WORKDIR /app

# The pool, the generated configs and the panel's editable sources.yaml live
# on a volume: a restart reuses them instead of starting with a cold pool.
RUN mkdir -p /var/lib/proxgate && chown -R 1000:1000 /var/lib/proxgate
USER 1000:1000
VOLUME ["/var/lib/proxgate"]

# "Is the port listening?" is not a health check — the listeners stay up even
# with an empty pool, so that check reports healthy while nothing can leave.
# This one routes a real request through our own inbound. Generous timeout:
# under host CPU throttling even the stdlib import can take 10-20s.
HEALTHCHECK --interval=120s --timeout=60s --start-period=120s --retries=3 \
    CMD ["python", "-m", "proxgate.health"]

# First start seeds /var/lib/proxgate/sources.yaml from the image default;
# after that the panel owns the volume copy.
ENTRYPOINT ["python", "-m", "proxgate", "serve", "--config", "/var/lib/proxgate/sources.yaml"]
