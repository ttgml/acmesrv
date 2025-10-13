FROM golang:1.25.2-bookworm AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -o acmesrv main.go


FROM debian:bookworm
# 配置常量
ENV DEFAULT_PORT=8080
RUN apt update && apt install -y ca-certificates openssl && \
    useradd acmesrv &&\
    rm -rf /var/lib/apt/lists/* 
WORKDIR /app
COPY --from=builder /app/acmesrv .
COPY entrypoint.sh .
RUN chmod +x /app/entrypoint.sh && \
    mkdir -p /app/data /app/certs && \
    chown -R acmesrv:acmesrv /app
USER acmesrv
EXPOSE ${DEFAULT_PORT}
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:${DEFAULT_PORT}/directory || exit 1
ENTRYPOINT ["/app/entrypoint.sh"]