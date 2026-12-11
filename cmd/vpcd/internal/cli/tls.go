package cli

import (
	"crypto/tls"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/vpcd"
	"github.com/spf13/cobra"
)

type tlsFlags struct {
	caFile             string
	certFile           string
	keyFile            string
	serverName         string
	allowedSubjects    []string
	allowedFingerprint []string
	insecureNoTLS      bool // intentionally CLI-flag-only; never loaded from config or env
}

func registerTLSFlags(cmd *cobra.Command, f *tlsFlags) {
	fs := cmd.Flags()
	fs.StringVar(&f.caFile, "tls-ca", "", "PEM CA certificate bundle to verify peer certificates (env VPCD_TLS_CA)")
	fs.StringVar(&f.certFile, "tls-cert", "", "PEM local certificate for TLS / mTLS (env VPCD_TLS_CERT)")
	fs.StringVar(&f.keyFile, "tls-key", "", "PEM private key matching --tls-cert (env VPCD_TLS_KEY)")
	fs.StringVar(&f.serverName, "tls-server-name", "", "expected server name (SNI) for outbound TLS verification")
	fs.StringSliceVar(&f.allowedSubjects, "allow-subject", nil, "allowed peer certificate Common Name or DNS SAN (repeatable)")
	fs.StringSliceVar(&f.allowedFingerprint, "allow-fingerprint", nil, "allowed peer leaf SHA-256 fingerprint hex (repeatable)")
	fs.BoolVar(&f.insecureNoTLS, "insecure-no-tls", false, "allow plaintext VPCD TCP on non-loopback addresses (unsafe; CLI-only)")
}

func (a *App) resolveTLSOptions(cmd *cobra.Command, f tlsFlags) vpcd.TLSOptions {
	return vpcd.TLSOptions{
		CAFile:              strings.TrimSpace(a.cfgString(cmd, "tls-ca", f.caFile)),
		CertFile:            strings.TrimSpace(a.cfgString(cmd, "tls-cert", f.certFile)),
		KeyFile:             strings.TrimSpace(a.cfgString(cmd, "tls-key", f.keyFile)),
		ServerName:          strings.TrimSpace(a.cfgString(cmd, "tls-server-name", f.serverName)),
		AllowedSubjects:     a.cfgStringSlice(cmd, "allow-subject", f.allowedSubjects),
		AllowedFingerprints: a.cfgStringSlice(cmd, "allow-fingerprint", f.allowedFingerprint),
	}
}

func tlsConfigured(opts vpcd.TLSOptions) bool {
	return opts.CAFile != "" || opts.CertFile != "" || opts.KeyFile != "" ||
		opts.ServerName != "" || len(opts.AllowedSubjects) > 0 || len(opts.AllowedFingerprints) > 0
}

func (a *App) buildServerTLS(cmd *cobra.Command, f tlsFlags, listenAddr string) (*tls.Config, error) {
	opts := a.resolveTLSOptions(cmd, f)
	if !tlsConfigured(opts) {
		if !vpcd.IsLoopbackAddr(listenAddr) && !f.insecureNoTLS {
			return nil, clierr.Usage("refusing plaintext listener on non-loopback address %q without --tls-ca, --tls-cert, and --tls-key (or --insecure-no-tls)", listenAddr)
		}
		return nil, nil
	}
	cfg, err := vpcd.ServerTLSConfig(opts)
	if err != nil {
		return nil, clierr.Usage("%v", err)
	}
	return cfg, nil
}

func (a *App) buildClientTLS(cmd *cobra.Command, f tlsFlags, dialAddr string) (*tls.Config, error) {
	opts := a.resolveTLSOptions(cmd, f)
	if !tlsConfigured(opts) {
		if !vpcd.IsLoopbackAddr(dialAddr) && !f.insecureNoTLS {
			return nil, clierr.Usage("refusing plaintext connection to non-loopback address %q without TLS options (or --insecure-no-tls)", dialAddr)
		}
		return nil, nil
	}
	cfg, err := vpcd.ClientTLSConfig(opts)
	if err != nil {
		return nil, clierr.Usage("%v", err)
	}
	return cfg, nil
}
