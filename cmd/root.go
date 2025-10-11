package cmd

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	caCertPath     string
	caKeyPath      string
	host           string
	port           int
	skipHTTP01     bool
	skipDNS01      bool
	dbPath         string
	debug          bool
	certValidityDays int
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "acmesrv",
	Short: "ACME protocol server for certificate issuance",
	Long: `A simple ACME protocol server implementation
that can issue certificates using a specified CA certificate and private key.`,
	// Uncomment the following line if your bare application
	// has an action associated with it:
	// Run: func(cmd *cobra.Command, args []string) { },
	CompletionOptions: cobra.CompletionOptions{
		DisableDefaultCmd: true, // 禁用默认的completion命令
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	// Here you will define your flags and configuration settings.
	// Cobra supports persistent flags, which, if defined here,
	// will be global for your application.

	// Required flags
	rootCmd.PersistentFlags().StringVar(&caCertPath, "ca", "", "Path to CA certificate (required)")
	rootCmd.MarkPersistentFlagRequired("ca")

	rootCmd.PersistentFlags().StringVar(&caKeyPath, "key", "", "Path to CA private key (required)")
	rootCmd.MarkPersistentFlagRequired("key")

	// Optional flags
	rootCmd.PersistentFlags().StringVar(&host, "host", "0.0.0.0", "Host to listen on")
	rootCmd.PersistentFlags().IntVar(&port, "port", 8080, "Port to listen on")
	rootCmd.PersistentFlags().BoolVar(&skipHTTP01, "skip-http01", false, "Skip HTTP-01 validation")
	rootCmd.PersistentFlags().BoolVar(&skipDNS01, "skip-dns01", false, "Skip DNS-01 validation")
	rootCmd.PersistentFlags().StringVar(&dbPath, "db-path", "./acme.db", "Path to SQLite3 database file")
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "Enable debug logging")
	rootCmd.PersistentFlags().IntVar(&certValidityDays, "days", 90, "Certificate validity period in days")

	// Cobra also supports local flags, which will only run
	// when this action is called directly.
	rootCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")

	// Bind viper with cobra flags
	viper.BindPFlag("ca", rootCmd.PersistentFlags().Lookup("ca"))
	viper.BindPFlag("key", rootCmd.PersistentFlags().Lookup("key"))
	viper.BindPFlag("host", rootCmd.PersistentFlags().Lookup("host"))
	viper.BindPFlag("port", rootCmd.PersistentFlags().Lookup("port"))
	viper.BindPFlag("skipHTTP01", rootCmd.PersistentFlags().Lookup("skip-http01"))
	viper.BindPFlag("skipDNS01", rootCmd.PersistentFlags().Lookup("skip-dns01"))
	viper.BindPFlag("dbPath", rootCmd.PersistentFlags().Lookup("db-path"))
	viper.BindPFlag("debug", rootCmd.PersistentFlags().Lookup("debug"))
	viper.BindPFlag("certValidityDays", rootCmd.PersistentFlags().Lookup("days"))
}
