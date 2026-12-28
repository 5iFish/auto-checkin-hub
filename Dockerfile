# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags="-s -w -X github.com/5iFish/auto-checkin-hub/internal/web.Version=${VERSION}" -o /out/auto-checkin-hub ./cmd/server

# Optional offline build context for pre-downloaded CloakBrowser tarballs:
#   docker build --target full --build-context cloakbrowser-cache=/tmp/cloakbrowser-cache .
# When omitted, this stage is empty and runtime-full downloads the pinned release tarball.
FROM scratch AS cloakbrowser-cache

FROM alpine:3.23 AS runtime-lite
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 ach && adduser -D -u 10001 -G ach -h /app ach \
    && mkdir -p /app/data && chown -R ach:ach /app
WORKDIR /app
ENV ACH_SERVER_ADDR=0.0.0.0:8080 ACH_DATA_DIR=/app/data
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/app/auto-checkin-hub", "-healthcheck"]
ENTRYPOINT ["/app/auto-checkin-hub"]

FROM runtime-lite AS lite
COPY --from=build /out/auto-checkin-hub /app/auto-checkin-hub

# Debian Bookworm glibc runtime for CloakBrowser (source-patched Chromium) + Xvfb.
# Default pinned releases (keyless public v146):
#   linux/amd64 -> chromium-v146.0.7680.177.5 (cloakbrowser-linux-x64.tar.gz)
#   linux/arm64 -> chromium-v146.0.7680.177.3 (cloakbrowser-linux-arm64.tar.gz)
FROM debian:bookworm-slim AS runtime-full
ARG TARGETARCH
ARG CLOAKBROWSER_VERSION=""
ARG CLOAKBROWSER_ASSET=""
ARG CLOAKBROWSER_SHA256=""
ARG CLOAKBROWSER_DOWNLOAD_URL=""
RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64|arm64) ;; \
        *) \
            echo "ERROR: CloakBrowser keyless v146 release only ships linux/amd64 and linux/arm64; got TARGETARCH=${TARGETARCH}. Build with --platform linux/amd64 or --target lite." >&2; \
            exit 1; \
            ;; \
    esac; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        tzdata \
        curl \
        xvfb \
        xauth \
        libnss3 \
        libnspr4 \
        libatk1.0-0 \
        libatk-bridge2.0-0 \
        libcups2 \
        libdbus-1-3 \
        libdrm2 \
        libexpat1 \
        libxkbcommon0 \
        libatspi2.0-0 \
        libxcomposite1 \
        libxdamage1 \
        libxfixes3 \
        libxrandr2 \
        libgbm1 \
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        libcairo2 \
        libasound2 \
        libx11-6 \
        libx11-xcb1 \
        libxcb1 \
        libxext6 \
        libxshmfence1 \
        libxss1 \
        libxtst6 \
        libfontconfig1 \
        libglib2.0-0 \
        fonts-liberation \
        fonts-noto-color-emoji \
        fonts-wqy-zenhei; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10001 ach; \
    useradd -u 10001 -g ach -d /app -m -s /usr/sbin/nologin ach; \
    mkdir -p /app/data /opt/cloakbrowser; \
    chown -R ach:ach /app
RUN --mount=type=bind,from=cloakbrowser-cache,source=/,target=/tmp/cloakbrowser-cache \
    set -eux; \
    case "${TARGETARCH}" in \
        amd64) \
            VERSION="${CLOAKBROWSER_VERSION:-146.0.7680.177.5}"; \
            ASSET="${CLOAKBROWSER_ASSET:-cloakbrowser-linux-x64.tar.gz}"; \
            SHA256="${CLOAKBROWSER_SHA256:-4a12bcde95fa1bb1beef2b41ab5e5c27c36be78e3be3d0dac8c64d705216670e}"; \
            ;; \
        arm64) \
            VERSION="${CLOAKBROWSER_VERSION:-146.0.7680.177.3}"; \
            ASSET="${CLOAKBROWSER_ASSET:-cloakbrowser-linux-arm64.tar.gz}"; \
            SHA256="${CLOAKBROWSER_SHA256:-8b71ce53b4fd131327331a31fba3835d71882d19bfaabde78dd0f5390bd16f45}"; \
            ;; \
        *) \
            echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; \
            exit 1; \
            ;; \
    esac; \
    TARBALL=""; \
    CLEANUP_TARBALL=0; \
    if [ -f "/tmp/cloakbrowser-cache/${ASSET}" ]; then \
        TARBALL="/tmp/cloakbrowser-cache/${ASSET}"; \
    else \
        URL="${CLOAKBROWSER_DOWNLOAD_URL:-https://github.com/CloakHQ/CloakBrowser/releases/download/chromium-v${VERSION}/${ASSET}}"; \
        TARBALL="/tmp/${ASSET}"; \
        CLEANUP_TARBALL=1; \
        curl -fSL --retry 3 --retry-delay 2 -o "${TARBALL}" "${URL}"; \
    fi; \
    echo "${SHA256}  ${TARBALL}" | sha256sum -c -; \
    tar -xzf "${TARBALL}" -C /opt/cloakbrowser; \
    rm -f /opt/cloakbrowser/chromedriver; \
    if [ "${CLEANUP_TARBALL}" = "1" ]; then rm -f "${TARBALL}"; fi; \
    chmod 0755 /opt/cloakbrowser/chrome; \
    ln -sf /opt/cloakbrowser/chrome /usr/bin/chromium
WORKDIR /app
ENV ACH_SERVER_ADDR=0.0.0.0:8080 \
    ACH_DATA_DIR=/app/data \
    ACH_BROWSER_BIN=/usr/bin/chromium
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/app/auto-checkin-hub", "-healthcheck"]
ENTRYPOINT ["/app/auto-checkin-hub"]

# 默认镜像：非 root，浏览器沙箱默认开启；主机须允许 user namespace。
# 使用原生 go-rod CDP 协议直接驱动内置 CloakBrowser（Chromium 146 源码级反检测补丁版）。
FROM runtime-full AS full
COPY --from=build /out/auto-checkin-hub /app/auto-checkin-hub
