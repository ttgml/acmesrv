package cmd

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"acmesrv/internal/acme"
	"acmesrv/internal/server"

	"github.com/spf13/cobra"
)

// serverCmd represents the server command
var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start the ACME server",
	Long: `Start the ACME protocol server that listens for certificate requests
and issues certificates using the specified CA certificate and private key.`,
	Run: func(cmd *cobra.Command, args []string) {
		// Validate required flags
		if caCertPath == "" {
			log.Fatal("CA certificate path is required")
		}
		if caKeyPath == "" {
			log.Fatal("CA private key path is required")
		}

		// Initialize CA
		ca, err := acme.NewCA(caCertPath, caKeyPath)
		if err != nil {
			log.Fatalf("Failed to initialize CA: %v", err)
		}

		// Set CRL URL if configured
		if crlURL != "" {
			ca.SetCRLURL(crlURL)
			log.Printf("CRL distribution point: %s\n", crlURL)
		}

		// Get CA certificate validity period
		caCert := ca.Certificate
		caValidDays := int(caCert.NotAfter.Sub(time.Now()).Hours() / 24)
		if caValidDays <= 0 {
			log.Fatalf("CA certificate has already expired")
		}

		// Initialize SQLite3 database
		db, err := acme.NewDatabase(dbPath)
		if err != nil {
			log.Fatalf("Failed to initialize database: %v", err)
		}
		defer func() {
			if err := db.Close(); err != nil {
				log.Printf("Warning: Failed to close database: %v", err)
			}
		}()

		// 提供更友好的数据库状态提示
		if db.IsNewDatabase() {
			log.Printf("✨ Initialized new database: %s\n", dbPath)
		} else {
			log.Printf("Using existing database: %s\n", dbPath)
		}

		// Initialize rate limit configuration
		rateLimitConfig := &acme.RateLimitConfig{
			RequestsPerSecond: rateLimitRPS,
			BurstSize:         rateLimitBurst,
			Enabled:           rateLimitEnabled,
		}

		// Initialize ACME service
		acmeService := acme.NewService(ca, skipHTTP01, skipDNS01, db, rateLimitConfig, crlDays)

		// Set certificate validity days from command line parameter
		if certValidityDays > 0 {
			if certValidityDays > caValidDays {
				log.Printf("Warning: Requested validity period (%d days) exceeds CA certificate validity (%d days), using CA validity period\n", certValidityDays, caValidDays)
				acmeService.SetCertValidityDays(caValidDays)
			} else {
				acmeService.SetCertValidityDays(certValidityDays)
				log.Printf("Certificate validity period set to %d days\n", certValidityDays)
			}
		} else {
			log.Printf("Using default certificate validity period of 90 days\n")
		}

		// Start cleanup routine for expired revocations
		acmeService.StartCleanupRoutine()

		// Initialize HTTP server
		handler := server.NewHandler(acmeService, debug, cors, trustProxy)

		// If debug mode is enabled, log it
		if debug {
			log.Println("Debug logging is enabled")
		}

		// If CORS is enabled, log it
		if cors {
			log.Println("CORS is enabled")
		}

		// If proxy header trust is enabled, log it
		if trustProxy {
			log.Println("Trusting X-Forwarded-* headers from a reverse proxy")
		}

		// Log rate limit configuration
		if rateLimitEnabled {
			log.Printf("Rate limiting enabled: %.1f requests/second, burst size: %d\n", rateLimitRPS, rateLimitBurst)
		} else {
			log.Println("Rate limiting is disabled")
		}

		// Start server
		addr := fmt.Sprintf("%s:%d", host, port)
		log.Printf("Starting ACME server on %s\n", addr)
		log.Printf("Using CA certificate: %s\n", caCertPath)
		log.Printf("Storing certificates in database: %s\n", dbPath)
		if skipHTTP01 {
			log.Printf("HTTP-01 validation is skipped\n")
		}
		if skipDNS01 {
			log.Printf("DNS-01 validation is skipped\n")
		}

		// Listen and serve (HTTPS when a TLS certificate/key pair is configured)
		if tlsCertPath != "" && tlsKeyPath != "" {
			log.Printf("TLS enabled using certificate %s\n", tlsCertPath)
			if err := http.ListenAndServeTLS(addr, tlsCertPath, tlsKeyPath, handler); err != nil {
				log.Fatalf("Server error: %v", err)
			}
			return
		}
		if err := http.ListenAndServe(addr, handler); err != nil {
			log.Fatalf("Server error: %v", err)
		}
	},
}

func init() {
	rootCmd.AddCommand(serverCmd)

	// Here you will define your flags and configuration settings.

	// Cobra supports Persistent Flags which will work for this command
	// and all subcommands, e.g.:
	// serverCmd.PersistentFlags().String("foo", "", "A help for foo")

	// Cobra supports local flags which will only run when this command
	// is called directly, e.g.:
	// serverCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")
}
