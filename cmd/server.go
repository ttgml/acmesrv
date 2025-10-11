package cmd

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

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

		// Get absolute path to certificate directory
		absCertDir := certDir
		if certDir == "" {
			absCertDir = "./certs"
		} else {
			var err error
			absCertDir, err = filepath.Abs(certDir)
			if err != nil {
				log.Printf("Warning: Failed to get absolute path for certificate directory: %v, using relative path: %s\n", err, certDir)
			}
		}

		// Create certificate directory if it doesn't exist
		if err := os.MkdirAll(absCertDir, 0755); err != nil {
			log.Fatalf("Failed to create certificate directory: %v", err)
		}

		// Initialize CA
		ca, err := acme.NewCA(caCertPath, caKeyPath)
		if err != nil {
			log.Fatalf("Failed to initialize CA: %v", err)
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
		log.Printf("Using database: %s\n", dbPath)

		// Initialize ACME service
		acmeService := acme.NewService(ca, absCertDir, skipHTTP01, skipDNS01, db)

		// Initialize HTTP server
	handler := server.NewHandler(acmeService, debug)
	
	// If debug mode is enabled, log it
	if debug {
		log.Println("Debug logging is enabled")
	}

		// Start server
		addr := fmt.Sprintf("%s:%d", host, port)
		log.Printf("Starting ACME server on %s\n", addr)
		log.Printf("Using CA certificate: %s\n", caCertPath)
		log.Printf("Storing certificates in: %s\n", absCertDir)
		if skipHTTP01 {
			log.Printf("HTTP-01 validation is skipped\n")
		}
		if skipDNS01 {
			log.Printf("DNS-01 validation is skipped\n")
		}

		// Listen and serve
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
