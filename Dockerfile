FROM golang:1.25-bookworm AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -o acmesrv main.go

FROM debian:12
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
VOLUME ["/app/data"]
ENV PORT=8080
ENV SKIP_HTTP01=false
ENV SKIP_DNS01=false
ENV DEBUG=false
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:${PORT}/directory || exit 1
ENTRYPOINT ["/app/entrypoint.sh"]