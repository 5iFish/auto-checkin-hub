# syntax=docker/dockerfile:1
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/5iFish/auto-checkin-hub/internal/web.Version=${VERSION}" -o /out/auto-checkin-hub ./cmd/server

FROM alpine:3.23 AS runtime
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 ach && adduser -D -u 10001 -G ach -h /app ach \
    && mkdir -p /app/data && chown -R ach:ach /app
WORKDIR /app
ENV ACH_SERVER_ADDR=0.0.0.0:8080 ACH_DATA_DIR=/app/data
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/app/auto-checkin-hub", "-healthcheck"]
ENTRYPOINT ["/app/auto-checkin-hub"]

FROM runtime AS lite
COPY --from=build /out/auto-checkin-hub /app/auto-checkin-hub

# 默认镜像：非 root，浏览器沙箱默认开启；主机须允许 user namespace。
# 集成固定版本的 agent-browser 静态 musl 二进制（无需 Node/Rust，适配低内存部署）。
FROM runtime AS full
ARG TARGETARCH
ARG AGENT_BROWSER_VERSION=v0.45.0
ARG AGENT_BROWSER_SHA256_AMD64=2f546d64dcf5faca94b8b98effa78233ffe25de1d7b78c8392ac444e6e9858b3
ARG AGENT_BROWSER_SHA256_ARM64=d219949cf44801cc9146fd346849970d858458eec8f49bcfe53c475f7c392fb3
USER root
RUN set -eux; \
    apk add --no-cache chromium font-noto-cjk; \
    arch="${TARGETARCH:-$(uname -m)}"; \
    case "${arch}" in \
      amd64|x86_64) asset="agent-browser-linux-musl-x64"; expected_sha="${AGENT_BROWSER_SHA256_AMD64}" ;; \
      arm64|aarch64) asset="agent-browser-linux-musl-arm64"; expected_sha="${AGENT_BROWSER_SHA256_ARM64}" ;; \
      *) echo "Unsupported arch: ${arch}" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/vercel-labs/agent-browser/releases/download/${AGENT_BROWSER_VERSION}/${asset}"; \
    wget -qO /usr/local/bin/agent-browser "${url}"; \
    echo "${expected_sha}  /usr/local/bin/agent-browser" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/agent-browser; \
    /usr/local/bin/agent-browser --version
RUN apk add --no-cache xvfb xvfb-run
ENV ACH_BROWSER_BIN=/usr/bin/chromium \
    ACH_AGENT_BROWSER_BIN=/usr/local/bin/agent-browser
USER 10001:10001
COPY --from=build /out/auto-checkin-hub /app/auto-checkin-hub
