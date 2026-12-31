# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src
ENV GOPROXY=https://goproxy.cn,direct
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tunnel-server .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata curl \
    && addgroup -S tunnel \
    && adduser -S -G tunnel tunnel
COPY --from=builder /out/tunnel-server /usr/local/bin/tunnel-server
RUN mkdir -p /data && chown -R tunnel:tunnel /data
USER tunnel
VOLUME ["/data"]
EXPOSE 8443 10000-10100
# Use curl, NOT busybox wget: busybox wget for https forks an ssl_client child
# that outlives wget and is reparented to PID 1 (tunnel-server). Go does not
# reap unknown orphans, so every check would leave a zombie behind (state Z).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS -k -o /dev/null https://127.0.0.1:8443/health || exit 1
ENTRYPOINT ["/usr/local/bin/tunnel-server"]
