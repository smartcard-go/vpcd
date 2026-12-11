package vpcd

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
)

// TLSOptions configures mutual TLS 1.3 authentication and optional leaf
// certificate pinning for VPCD relay and bridge endpoints.
type TLSOptions struct {
	// CAFile is the PEM bundle of trusted Certificate Authorities.
	// Required for [ServerTLSConfig].
	CAFile string

	// CertFile and KeyFile are the local PEM-encoded certificate and private key.
	// Required for [ServerTLSConfig], and used by [ClientTLSConfig] for mTLS.
	CertFile string
	KeyFile  string

	// ServerName sets the TLS Server Name Indication (SNI) and hostname verified
	// on client connections when connecting by IP or internal hostname.
	ServerName string

	// AllowedSubjects restricts verified peer leaf certificates to entries
	// matching the certificate Common Name or at least one DNS SAN.
	AllowedSubjects []string

	// AllowedFingerprints restricts verified peer leaf certificates to entries
	// matching the SHA-256 hex digest of the DER-encoded leaf certificate
	// (colons, spaces, hyphens, and case are ignored).
	AllowedFingerprints []string
}

type parsedPinning struct {
	subjects     []string
	fingerprints [][sha256.Size]byte
}

func parsePinning(opts TLSOptions) (parsedPinning, error) {
	var p parsedPinning
	for _, s := range opts.AllowedSubjects {
		s = strings.TrimSpace(s)
		if s != "" {
			p.subjects = append(p.subjects, s)
		}
	}
	for _, raw := range opts.AllowedFingerprints {
		norm := strings.NewReplacer(":", "", "-", "", " ", "", "\t", "").Replace(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		b, err := hex.DecodeString(norm)
		if err != nil || len(b) != sha256.Size {
			return parsedPinning{}, fmt.Errorf("vpcd: invalid SHA-256 certificate fingerprint %q", raw)
		}
		var sum [sha256.Size]byte
		copy(sum[:], b)
		p.fingerprints = append(p.fingerprints, sum)
	}
	return p, nil
}

func (p parsedPinning) active() bool {
	return len(p.subjects) > 0 || len(p.fingerprints) > 0
}

func (p parsedPinning) verifyConnection(cs tls.ConnectionState) error {
	if !p.active() {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return errors.New("vpcd: peer presented no leaf certificate")
	}
	leaf := cs.PeerCertificates[0]
	if len(p.subjects) > 0 && !matchSubject(leaf, p.subjects) {
		return fmt.Errorf("vpcd: peer certificate subject %q is not in allowed subjects", leaf.Subject.CommonName)
	}
	if len(p.fingerprints) > 0 && !matchFingerprint(leaf, p.fingerprints) {
		sum := sha256.Sum256(leaf.Raw)
		return fmt.Errorf("vpcd: peer certificate fingerprint %s is not in allowed fingerprints", hex.EncodeToString(sum[:]))
	}
	return nil
}

func matchSubject(leaf *x509.Certificate, allowed []string) bool {
	if leaf.Subject.CommonName != "" && slices.Contains(allowed, leaf.Subject.CommonName) {
		return true
	}
	for _, dns := range leaf.DNSNames {
		if slices.Contains(allowed, dns) {
			return true
		}
	}
	return false
}

func matchFingerprint(leaf *x509.Certificate, allowed [][sha256.Size]byte) bool {
	sum := sha256.Sum256(leaf.Raw)
	for i := range allowed {
		if subtle.ConstantTimeCompare(sum[:], allowed[i][:]) == 1 {
			return true
		}
	}
	return false
}

func loadCertPool(caFile string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("vpcd: read CA file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("vpcd: parse CA file %s: no valid PEM certificates found", caFile)
	}
	return pool, nil
}

// ServerTLSConfig builds a strict TLS 1.3 mutual-TLS server configuration.
// CAFile, CertFile, and KeyFile are all required.
func ServerTLSConfig(opts TLSOptions) (*tls.Config, error) {
	if opts.CAFile == "" {
		return nil, errors.New("vpcd: server TLS requires CAFile for mutual authentication")
	}
	if opts.CertFile == "" || opts.KeyFile == "" {
		return nil, errors.New("vpcd: server TLS requires both CertFile and KeyFile")
	}
	pinning, err := parsePinning(opts)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("vpcd: load server keypair: %w", err)
	}
	caPool, err := loadCertPool(opts.CAFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	if pinning.active() {
		cfg.VerifyConnection = pinning.verifyConnection
	}
	return cfg, nil
}

// ClientTLSConfig builds a strict TLS 1.3 client configuration with optional
// client certificate (mTLS) and leaf certificate pinning.
func ClientTLSConfig(opts TLSOptions) (*tls.Config, error) {
	pinning, err := parsePinning(opts)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: opts.ServerName,
	}
	if opts.CAFile != "" {
		pool, err := loadCertPool(opts.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = pool
	}
	if opts.CertFile != "" || opts.KeyFile != "" {
		if opts.CertFile == "" || opts.KeyFile == "" {
			return nil, errors.New("vpcd: client TLS requires both CertFile and KeyFile")
		}
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("vpcd: load client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if pinning.active() {
		cfg.VerifyConnection = pinning.verifyConnection
	}
	return cfg, nil
}

// PeerSummary extracts the authenticated leaf certificate subject and SHA-256
// hex fingerprint from conn if it is a TLS connection with a peer certificate.
func PeerSummary(conn net.Conn) (subject, fingerprint string, isTLS bool) {
	type connStater interface {
		ConnectionState() tls.ConnectionState
	}
	tc, ok := conn.(connStater)
	if !ok {
		return "", "", false
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return "", "", true
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	subj := leaf.Subject.String()
	if subj == "" {
		subj = leaf.Subject.CommonName
	}
	return subj, hex.EncodeToString(sum[:]), true
}

// IsLoopbackAddr reports whether host[:port] targets a loopback interface
// (localhost, 127.0.0.0/8, or ::1). Wildcard addresses such as ":35963" or
// "0.0.0.0:35963" return false.
func IsLoopbackAddr(addr string) bool {
	host := strings.TrimSpace(addr)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
