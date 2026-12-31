# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src
ENV GOPROXY=https://goproxy.cn,direct
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tunnel-server .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S tunnel \
    && adduser -S -G tunnel tunnel
COPY --from=builder /out/tunnel-server /usr/local/bin/tunnel-server
RUN mkdir -p /data && chown -R tunnel:tunnel /data
USER tunnel
VOLUME ["/data"]
EXPOSE 8443 10000-10100
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:8443/health || exit 1
ENTRYPOINT ["/usr/local/bin/tunnel-server"]
