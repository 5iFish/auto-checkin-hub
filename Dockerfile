# syntax=docker/dockerfile:1
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/5iFish/auto-checkin-hub/internal/web.Version=${VERSION}" -o /out/auto-checkin-hub ./cmd/server

FROM alpine:3.23 AS lite
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 ach && adduser -D -u 10001 -G ach -h /app ach \
    && mkdir -p /app/data && chown -R ach:ach /app
WORKDIR /app
COPY --from=build /out/auto-checkin-hub /app/auto-checkin-hub
ENV ACH_SERVER_ADDR=0.0.0.0:8080 ACH_DATA_DIR=/app/data
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/app/auto-checkin-hub", "-healthcheck"]
ENTRYPOINT ["/app/auto-checkin-hub"]

# 默认镜像：非 root，浏览器沙箱默认开启；主机须允许 user namespace。
FROM lite AS full
USER root
RUN apk add --no-cache chromium font-noto-cjk
ENV ACH_BROWSER_BIN=/usr/bin/chromium
USER 10001:10001
