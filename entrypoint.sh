#!/bin/sh
set -e

# Set default paths
CA_CERT_PATH="${CA_CERT_PATH:-/app/data/ca.pem}"
CA_KEY_PATH="${CA_KEY_PATH:-/app/data/ca.key}"
DB_PATH="${DB_PATH:-/app/data/acme.db}"
SKIP_HTTP01="${SKIP_HTTP01:-false}"
SKIP_DNS01="${SKIP_DNS01:-false}"
DAYS="${DAYS:-90}"
DEBUG="${DEBUG:-false}"
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8080}"

# Ensure data directory exists
mkdir -p /app/data

# Check if there are runtime arguments
if [ "$#" -gt 0 ]; then
    echo "[ENTRYPOINT] Detected runtime arguments, executing: acmesrv $@"
    exec ./acmesrv "$@"
else
    echo "[ENTRYPOINT] No runtime arguments detected, generating CA certificate and starting server"
    
    # Check if CA certificate already exists
    if [ ! -f "$CA_CERT_PATH" ] || [ ! -f "$CA_KEY_PATH" ]; then
        echo "[ENTRYPOINT] Generating new CA certificate and private key..."
        
        # Generate CA private key
        openssl genrsa -out "$CA_KEY_PATH" 4096
        
        # Generate CA certificate
        openssl req -new -x509 -key "$CA_KEY_PATH" -sha256 -out "$CA_CERT_PATH" -days 3650 -subj "/C=US/ST=State/L=City/O=ACME Server/CN=ACME CA"
        
        echo "[ENTRYPOINT] CA certificate generation completed"
        echo "[ENTRYPOINT] CA certificate path: $CA_CERT_PATH"
        echo "[ENTRYPOINT] CA private key path: $CA_KEY_PATH"
    else
        echo "[ENTRYPOINT] Using existing CA certificate"
        echo "[ENTRYPOINT] CA certificate path: $CA_CERT_PATH"
        echo "[ENTRYPOINT] CA private key path: $CA_KEY_PATH"
    fi
    
    # Display certificate information
    echo "[ENTRYPOINT] CA certificate information:"
    openssl x509 -in "$CA_CERT_PATH" -noout -subject -issuer -dates

    # Build ACME server arguments
    ARGS="server --ca $CA_CERT_PATH --key $CA_KEY_PATH --db-path $DB_PATH --host $HOST --port $PORT --days $DAYS"
    
    # Add conditional flags based on environment variables
    if [ "$SKIP_HTTP01" = "true" ]; then
        ARGS="$ARGS --skip-http01"
        echo "[ENTRYPOINT] HTTP-01 challenge is disabled"
    fi
    
    if [ "$SKIP_DNS01" = "true" ]; then
        ARGS="$ARGS --skip-dns01"
        echo "[ENTRYPOINT] DNS-01 challenge is disabled"
    fi
    
    if [ "$DEBUG" = "true" ]; then
        ARGS="$ARGS --debug"
        echo "[ENTRYPOINT] Debug mode is enabled"
    fi

    # Start ACME server
    echo "[ENTRYPOINT] Starting ACME server with arguments: $ARGS"
    exec ./acmesrv $ARGS
fi