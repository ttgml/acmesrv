#!/bin/sh
set -e

# Set default paths
CA_CERT_PATH="/app/data/ca.pem"
CA_KEY_PATH="/app/data/ca.key"
DB_PATH="/app/data/acme.db"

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
    
    # Start ACME server
    echo "[ENTRYPOINT] Starting ACME server..."
    exec ./acmesrv server \
        --ca "$CA_CERT_PATH" \
        --key "$CA_KEY_PATH" \
        --db-path "$DB_PATH" \
        --skip-http01 \
        --skip-dns01 \
        --debug
fi


