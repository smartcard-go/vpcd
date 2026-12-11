package cli_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv/pivtest"
	"github.com/smartcard-go/vpcd"
	"github.com/smartcard-go/vpcd/cmd/vpcd/internal/cli"
)

func runCLI(ctx context.Context, args ...string) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = cli.Execute(ctx, args, strings.NewReader(""), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestCLIReadersAndEmptyReaders(t *testing.T) {
	svc := pcsctest.Use(t)

	code, out, errOut := runCLI(t.Context(), "readers")
	if code != clierr.ExitOK || !strings.Contains(out, "no readers attached") {
		t.Fatalf("empty readers = (%d, %q, %q)", code, out, errOut)
	}

	pivCard := pivtest.NewCard()
	svc.AddReader(pcsc.Reader("Test Reader 0"), &pcsctest.Card{
		ATR:     pcsc.ATR("\x3B\xF8\x13\x00"),
		Respond: pivCard.Respond,
	})
	svc.AddReader(pcsc.Reader("Empty Reader 1"), nil)

	code, out, errOut = runCLI(t.Context(), "readers")
	if code != clierr.ExitOK {
		t.Fatalf("readers exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"READER", "STATE", "ATR", "Test Reader 0", "present", "3BF81300", "Empty Reader 1", "empty"} {
		if !strings.Contains(out, want) {
			t.Fatalf("readers output missing %q:\n%s", want, out)
		}
	}
}

func TestCLIStatusPlainAndTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	pivCard := pivtest.NewCard()
	atr := []byte{0x3B, 0xF8, 0x13, 0x00, 0x81}
	vCard := vpcd.TransmitterCard(atr, pivCard.Transmit, pivCard.Reset)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = vpcd.ServeListener(ctx, ln, vCard) }()

	code, out, errOut := runCLI(ctx, "status", ln.Addr().String())
	if code != clierr.ExitOK {
		t.Fatalf("status exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"3BF8130081", "present", "1.0", "A00000030800001000"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}

	// Test TLS status reporting TLS peer + fingerprint.
	dir := t.TempDir()
	genKey := func() *ecdsa.PrivateKey {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return k
	}
	writePair := func(name string, der []byte, key *ecdsa.PrivateKey) (string, string, string) {
		cp := filepath.Join(dir, name+".crt")
		_ = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		sum := sha256.Sum256(der)
		if key == nil {
			return cp, "", hex.EncodeToString(sum[:])
		}
		kd, _ := x509.MarshalECPrivateKey(key)
		kp := filepath.Join(dir, name+".key")
		_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
		return cp, kp, hex.EncodeToString(sum[:])
	}
	caKey := genKey()
	caDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}}, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caFile, _, _ := writePair("ca", caDER, nil)

	srvKey := genKey()
	srvDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "vpcd-server"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, &srvKey.PublicKey, caKey)
	srvCert, srvKeyFile, srvFP := writePair("srv", srvDER, srvKey)

	cliKey := genKey()
	cliDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "vpcd-status"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, caCert, &cliKey.PublicKey, caKey)
	cliCert, cliKeyFile, _ := writePair("cli", cliDER, cliKey)

	srvTLS, err := vpcd.ServerTLSConfig(vpcd.TLSOptions{CAFile: caFile, CertFile: srvCert, KeyFile: srvKeyFile})
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = vpcd.ServeListener(ctx, tlsLn, vCard, vpcd.WithTLSConfig(srvTLS)) }()

	code, out, errOut = runCLI(ctx, "status", tlsLn.Addr().String(),
		"--tls-ca", caFile, "--tls-cert", cliCert, "--tls-key", cliKeyFile,
	)
	if code != clierr.ExitOK {
		t.Fatalf("tls status exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"TLS peer", "CN=vpcd-server", "TLS fingerprint", srvFP} {
		if !strings.Contains(out, want) {
			t.Fatalf("tls status output missing %q:\n%s", want, out)
		}
	}
}

func TestCLIConfigAndSecurityGuardrails(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("policy: piv-admin\nreader: YubiKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t.Context(), "--config", cfgPath, "config", "show")
	if code != clierr.ExitOK {
		t.Fatalf("config show exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, cfgPath) || !strings.Contains(out, "piv-admin") || !strings.Contains(out, "YubiKey") {
		t.Fatalf("unexpected config show output:\n%s", out)
	}

	badCfg := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("pin: 123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t.Context(), "--config", badCfg, "config", "show")
	if code != clierr.ExitUsage || !strings.Contains(errOut, "secret key") {
		t.Fatalf("forbidden secret config = (%d, %q), want ExitUsage", code, errOut)
	}

	// Non-loopback plaintext guardrails and loopback-only vpcd bridge sockets.
	for _, args := range [][]string{
		{"relay", "--connect", "10.8.0.1:35963"},
		{"bridge", "--listen", "10.8.0.1:35964"},
		{"bridge", "--listen", "127.0.0.1:35964", "--vpcd-listen", "0.0.0.0:35963"},
		{"bridge", "--listen", "127.0.0.1:35964", "--vpcd-dial", "10.0.0.5:35963"},
	} {
		code, _, errOut := runCLI(t.Context(), args...)
		if code != clierr.ExitUsage {
			t.Fatalf("args %v = exit %d (%q), want ExitUsage (%d)", args, code, errOut, clierr.ExitUsage)
		}
	}
}

func TestCLIShellCompletionsAndMissingArgHelp(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"__complete", "relay", "--policy", ""}, "piv\t"},
		{[]string{"__complete", "relay", "--slots", ""}, "9a\t"},
		{[]string{"__complete", "relay", "--slots", "9a,"}, "9a,9c\t"},
		{[]string{"__complete", "relay", "--share", ""}, "exclusive\t"},
		{[]string{"__complete", "status", ""}, "127.0.0.1:35963"},
	} {
		code, out, errOut := runCLI(t.Context(), tc.args...)
		if code != clierr.ExitOK || !strings.Contains(out, tc.want) {
			t.Fatalf("__complete %v = (%d, out=%q, err=%q), want %q", tc.args, code, out, errOut, tc.want)
		}
	}

	// No-op missing-arg help works cleanly on config parent help or invalid command.
	code, _, _ := runCLI(t.Context(), "bridge", "--unknown-flag")
	if code != clierr.ExitUsage {
		t.Fatalf("unknown flag = %d, want ExitUsage", code)
	}
}

func TestCLIRelayAndBridgeCancellationLifecycle(t *testing.T) {
	svc := pcsctest.Use(t)
	pivCard := pivtest.NewCard()
	svc.AddReader(pcsc.Reader("Mock Reader 0"), &pcsctest.Card{
		ATR:     pcsc.ATR("\x3B\xF8\x13\x00"),
		Respond: pivCard.Respond,
	})

	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	remoteAddr := freeAddr()
	localAddr := freeAddr()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	bridgeDone := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(ctx, "bridge", "--listen", remoteAddr, "--vpcd-listen", localAddr)
		bridgeDone <- code
	}()

	relayDone := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(ctx, "relay", "--connect", remoteAddr, "--policy", "piv")
		relayDone <- code
	}()

	// Wait until localAddr is listening and passes status check!
	var statusCode int
	var statusOut string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		statusCode, statusOut, _ = runCLI(ctx, "status", localAddr)
		if statusCode == clierr.ExitOK && strings.Contains(statusOut, "3BF81300") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if statusCode != clierr.ExitOK || !strings.Contains(statusOut, "3BF81300") {
		t.Fatalf("status via live CLI relay+bridge failed: code=%d out=%q", statusCode, statusOut)
	}

	cancel()
	if c := <-relayDone; c != clierr.ExitOK {
		t.Fatalf("relay exit code = %d, want ExitOK", c)
	}
	if c := <-bridgeDone; c != clierr.ExitOK {
		t.Fatalf("bridge exit code = %d, want ExitOK", c)
	}
}
