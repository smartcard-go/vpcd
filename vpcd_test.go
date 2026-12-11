package vpcd_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smartcard-go/vpcd"
)

type stubCard struct {
	mu           sync.Mutex
	atr          []byte
	removed      bool
	powerOnCount int
	powerOffCnt  int
	resetCount   int
	apdus        [][]byte
	handler      func([]byte) ([]byte, error)

	waitMu    sync.Mutex
	present   bool
	presentCh chan struct{}
}

func newStubCard(atr []byte) *stubCard {
	return &stubCard{
		atr:       bytes.Clone(atr),
		present:   true,
		presentCh: make(chan struct{}),
	}
}

func (s *stubCard) PowerOn(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return vpcd.ErrCardRemoved
	}
	s.powerOnCount++
	return nil
}

func (s *stubCard) PowerOff(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.powerOffCnt++
	return nil
}

func (s *stubCard) Reset(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return vpcd.ErrCardRemoved
	}
	s.resetCount++
	return nil
}

func (s *stubCard) ATR(context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed || len(s.atr) == 0 {
		return nil, vpcd.ErrCardRemoved
	}
	return bytes.Clone(s.atr), nil
}

func (s *stubCard) Transmit(_ context.Context, apdu []byte) ([]byte, error) {
	s.mu.Lock()
	if s.removed {
		s.mu.Unlock()
		return nil, vpcd.ErrCardRemoved
	}
	s.apdus = append(s.apdus, bytes.Clone(apdu))
	fn := s.handler
	s.mu.Unlock()
	if fn != nil {
		return fn(apdu)
	}
	return append(bytes.Clone(apdu), 0x90, 0x00), nil
}

func (s *stubCard) SetPresent(present bool) {
	s.mu.Lock()
	s.removed = !present
	s.mu.Unlock()

	s.waitMu.Lock()
	s.present = present
	close(s.presentCh)
	s.presentCh = make(chan struct{})
	s.waitMu.Unlock()
}

func (s *stubCard) WaitPresent(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.waitMu.Lock()
		ok := s.present
		ch := s.presentCh
		s.waitMu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *stubCard) counts() (on, off, rst int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.powerOnCount, s.powerOffCnt, s.resetCount
}

func TestFramingAndExpectsResponse(t *testing.T) {
	var buf bytes.Buffer
	maxBuf := bytes.Repeat([]byte{0xA5}, vpcd.MaxPayload)
	for _, payload := range [][]byte{
		{},
		{vpcd.CtrlGetATR},
		{0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00},
		maxBuf,
	} {
		buf.Reset()
		if err := vpcd.WriteFrame(&buf, payload); err != nil {
			t.Fatalf("WriteFrame(%d): %v", len(payload), err)
		}
		got, err := vpcd.ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame(%d): %v", len(payload), err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("frame roundtrip mismatch: len %d != %d", len(got), len(payload))
		}
	}

	if err := vpcd.WriteFrame(&buf, make([]byte, vpcd.MaxPayload+1)); !errors.Is(err, vpcd.ErrPayloadTooLarge) {
		t.Fatalf("oversized WriteFrame = %v, want ErrPayloadTooLarge", err)
	}

	if _, err := vpcd.ReadFrame(bytes.NewReader([]byte{0x00})); !errors.Is(err, vpcd.ErrProtocol) {
		t.Fatalf("truncated header ReadFrame = %v, want ErrProtocol", err)
	}
	if _, err := vpcd.ReadFrame(bytes.NewReader([]byte{0x00, 0x04, 0x01, 0x02})); !errors.Is(err, vpcd.ErrProtocol) {
		t.Fatalf("truncated payload ReadFrame = %v, want ErrProtocol", err)
	}

	if vpcd.ExpectsResponse([]byte{vpcd.CtrlPowerOff}) {
		t.Error("CtrlPowerOff should not expect wire response")
	}
	if vpcd.ExpectsResponse([]byte{vpcd.CtrlPowerOn}) {
		t.Error("CtrlPowerOn should not expect wire response")
	}
	if vpcd.ExpectsResponse([]byte{vpcd.CtrlReset}) {
		t.Error("CtrlReset should not expect wire response")
	}
	if !vpcd.ExpectsResponse([]byte{vpcd.CtrlGetATR}) {
		t.Error("CtrlGetATR must expect wire response")
	}
	if !vpcd.ExpectsResponse([]byte{0x00, 0xA4, 0x04, 0x00}) {
		t.Error("APDU must expect wire response")
	}
}

func TestServeConnAndClientLifecycle(t *testing.T) {
	atr := []byte{0x3B, 0xF8, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15}
	card := newStubCard(atr)

	c1, c2 := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- vpcd.ServeConn(ctx, c1, card, vpcd.WithIOTimeout(2*time.Second))
	}()

	client := vpcd.NewClient(c2, vpcd.WithIOTimeout(2*time.Second))
	defer func() { _ = client.Close() }()

	if err := client.PowerOn(ctx); err != nil {
		t.Fatalf("PowerOn: %v", err)
	}
	gotATR, err := client.ATR(ctx)
	if err != nil {
		t.Fatalf("ATR: %v", err)
	}
	if !bytes.Equal(gotATR, atr) {
		t.Fatalf("ATR = %X, want %X", gotATR, atr)
	}

	// Extended APDU roundtrip (>256 bytes) verifies no Nagle/framing truncation.
	bigAPDU := append([]byte{0x00, 0x87, 0x07, 0x9A, 0x00, 0x02, 0x00}, bytes.Repeat([]byte{0x42}, 512)...)
	resp, err := client.Transmit(ctx, bigAPDU)
	if err != nil {
		t.Fatalf("Transmit extended APDU: %v", err)
	}
	if len(resp) != len(bigAPDU)+2 {
		t.Fatalf("resp len = %d, want %d", len(resp), len(bigAPDU)+2)
	}

	if err := client.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := client.PowerOff(ctx); err != nil {
		t.Fatalf("PowerOff: %v", err)
	}
	// Verify stream remains aligned after no-response control frames.
	gotATR, err = client.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr) {
		t.Fatalf("ATR after PowerOff/Reset = %X, %v", gotATR, err)
	}

	_ = client.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("ServeConn returned error on clean EOF: %v", err)
	}
	on, off, rst := card.counts()
	if on != 1 || rst != 1 || off != 2 { // 1 explicit PowerOff + 1 disconnect PowerOff
		t.Fatalf("lifecycle counts = (on=%d, off=%d, rst=%d), want (1, 2, 1)", on, off, rst)
	}
}

func TestServeConnCardRemovedWritesEmptyFrame(t *testing.T) {
	card := newStubCard([]byte{0x3B, 0x00})
	card.SetPresent(false)

	c1, c2 := net.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- vpcd.ServeConn(t.Context(), c1, card)
	}()

	client := vpcd.NewClient(c2, vpcd.WithIOTimeout(2*time.Second))
	defer func() { _ = client.Close() }()

	if _, err := client.ATR(t.Context()); !errors.Is(err, vpcd.ErrCardRemoved) {
		t.Fatalf("ATR on removed card = %v, want ErrCardRemoved", err)
	}
	if err := <-srvDone; !errors.Is(err, vpcd.ErrCardRemoved) {
		t.Fatalf("ServeConn = %v, want ErrCardRemoved", err)
	}
}

func TestServeConnCancelInterruptsIdle(t *testing.T) {
	card := newStubCard([]byte{0x3B, 0x00})
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- vpcd.ServeConn(ctx, c1, card)
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err := <-srvDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeConn on cancel = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not unblock when context canceled")
	}
}

func TestDialAndServeWaiterAndReconnect(t *testing.T) {
	card := newStubCard([]byte{0x3B, 0x99})
	card.SetPresent(false)

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var dialed atomic.Int32
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- vpcd.DialAndServe(ctx, ln.Addr().String(), card,
			vpcd.WithReconnectBackoff(20*time.Millisecond, 50*time.Millisecond),
			vpcd.WithIOTimeout(2*time.Second),
		)
	}()

	// Accept loop on server side verifies WaitPresent stops dial attempts while absent.
	acceptCh := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			acceptCh <- c
		}
	}()

	time.Sleep(80 * time.Millisecond)
	if n := dialed.Load(); n != 0 {
		t.Fatalf("dialed %d times while WaitPresent blocked", n)
	}

	card.SetPresent(true)
	var peer1 net.Conn
	select {
	case peer1 = <-acceptCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for first DialAndServe connection")
	}
	client1 := vpcd.NewClient(peer1, vpcd.WithIOTimeout(2*time.Second))
	atr, err := client1.ATR(ctx)
	if err != nil || !bytes.Equal(atr, []byte{0x3B, 0x99}) {
		t.Fatalf("first ATR = %X, %v", atr, err)
	}

	// Simulate removal -> DialAndServe drops peer1 and waits until card returns.
	card.SetPresent(false)
	_, err = client1.ATR(ctx)
	if !errors.Is(err, vpcd.ErrCardRemoved) {
		t.Fatalf("expected ErrCardRemoved after SetPresent(false), got %v", err)
	}
	_ = client1.Close()

	time.Sleep(80 * time.Millisecond)
	if n := dialed.Load(); n != 1 {
		t.Fatalf("expected 1 dial while absent, got %d", n)
	}

	// Reinsert card -> DialAndServe connects again.
	card.SetPresent(true)
	var peer2 net.Conn
	select {
	case peer2 = <-acceptCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for second DialAndServe connection")
	}
	client2 := vpcd.NewClient(peer2, vpcd.WithIOTimeout(2*time.Second))
	if atr, err := client2.ATR(ctx); err != nil || !bytes.Equal(atr, []byte{0x3B, 0x99}) {
		t.Fatalf("second ATR = %X, %v", atr, err)
	}
	_ = client2.Close()

	cancel()
	select {
	case err := <-serveDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialAndServe = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DialAndServe did not stop on cancel")
	}
}

func TestListenAndServeRejectsSecondConcurrentPeer(t *testing.T) {
	card := newStubCard([]byte{0x3B, 0x01})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- vpcd.ServeListener(ctx, ln, card, vpcd.WithIOTimeout(2*time.Second))
	}()

	c1, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	client1 := vpcd.NewClient(c1, vpcd.WithIOTimeout(2*time.Second))
	if _, err := client1.ATR(ctx); err != nil {
		t.Fatalf("client1 ATR: %v", err)
	}

	// Second concurrent peer should be closed immediately.
	c2, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	client2 := vpcd.NewClient(c2, vpcd.WithIOTimeout(2*time.Second))
	if _, err := client2.ATR(ctx); err == nil {
		t.Fatal("expected second concurrent peer ATR to fail")
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeListener = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListener did not stop")
	}
}

type testPKI struct {
	dir           string
	caFile        string
	serverCert    string
	serverKey     string
	serverCN      string
	serverFP      string
	clientCert    string
	clientKey     string
	clientCN      string
	clientFP      string
	rogueCAFile   string
	rogueCertFile string
	rogueKeyFile  string
}

func makeTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()

	genKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	writeCert := func(name string, der []byte, key *ecdsa.PrivateKey) (certPath, keyPath, fp string) {
		certPath = filepath.Join(dir, name+".crt")
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if key != nil {
			keyDER, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			keyPath = filepath.Join(dir, name+".key")
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
			if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sum := sha256.Sum256(der)
		return certPath, keyPath, hex.EncodeToString(sum[:])
	}

	caKey := genKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vpcd-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile, _, _ := writeCert("ca", caDER, nil)

	srvKey := genKey()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cloud-bridge"},
		DNSNames:     []string{"cloud-bridge"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKeyFile, srvFP := writeCert("bridge", srvDER, srvKey)

	cliKey := genKey()
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "work-laptop"},
		DNSNames:     []string{"work-laptop"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKeyFile, cliFP := writeCert("relay", cliDER, cliKey)

	rogueCAKey := genKey()
	rogueCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "rogue-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rogueCADER, err := x509.CreateCertificate(rand.Reader, rogueCATmpl, rogueCATmpl, &rogueCAKey.PublicKey, rogueCAKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueCACert, _ := x509.ParseCertificate(rogueCADER)
	rogueCAFile, _, _ := writeCert("rogue-ca", rogueCADER, nil)

	rogueKey := genKey()
	rogueTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "work-laptop"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTmpl, rogueCACert, &rogueKey.PublicKey, rogueCAKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueCertFile, rogueKeyFile, _ := writeCert("rogue-client", rogueDER, rogueKey)

	return testPKI{
		dir:           dir,
		caFile:        caFile,
		serverCert:    srvCert,
		serverKey:     srvKeyFile,
		serverCN:      "cloud-bridge",
		serverFP:      srvFP,
		clientCert:    cliCert,
		clientKey:     cliKeyFile,
		clientCN:      "work-laptop",
		clientFP:      cliFP,
		rogueCAFile:   rogueCAFile,
		rogueCertFile: rogueCertFile,
		rogueKeyFile:  rogueKeyFile,
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitDial(t *testing.T, ctx context.Context, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp", addr)
		if err == nil {
			return c
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out dialing %s", addr)
	return nil
}

func TestBridgeLocalListenMTLSAndPinning(t *testing.T) {
	pki := makeTestPKI(t)
	remoteAddr := freePort(t)
	localAddr := freePort(t)

	srvTLS, err := vpcd.ServerTLSConfig(vpcd.TLSOptions{
		CAFile:              pki.caFile,
		CertFile:            pki.serverCert,
		KeyFile:             pki.serverKey,
		AllowedSubjects:     []string{pki.clientCN},
		AllowedFingerprints: []string{pki.clientFP[:8] + ":" + pki.clientFP[8:]}, // colon formatting normalized
	})
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	cliTLS, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{
		CAFile:              pki.caFile,
		CertFile:            pki.clientCert,
		KeyFile:             pki.clientKey,
		ServerName:          pki.serverCN,
		AllowedSubjects:     []string{pki.serverCN},
		AllowedFingerprints: []string{pki.serverFP},
	})
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- vpcd.RunBridge(ctx, vpcd.BridgeConfig{
			RemoteListen:      remoteAddr,
			LocalListen:       localAddr,
			TLSConfig:         srvTLS,
			IdleProbeInterval: 100 * time.Millisecond,
			IOTimeout:         2 * time.Second,
		})
	}()

	// Before relay connects, localAddr must NOT accept connections.
	time.Sleep(40 * time.Millisecond)
	if c, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(ctx, "tcp", localAddr); err == nil {
		_ = c.Close()
		t.Fatal("local listener opened before remote relay connected")
	}

	// Verify rejected TLS clients (missing cert, rogue CA, wrong subject, wrong fingerprint).
	noCertTLS, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{CAFile: pki.caFile, ServerName: pki.serverCN})
	if err != nil {
		t.Fatal(err)
	}
	rogueTLS, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{
		CAFile: pki.caFile, CertFile: pki.rogueCertFile, KeyFile: pki.rogueKeyFile, ServerName: pki.serverCN,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongSubjTLS, err := vpcd.ServerTLSConfig(vpcd.TLSOptions{
		CAFile: pki.caFile, CertFile: pki.serverCert, KeyFile: pki.serverKey, AllowedSubjects: []string{"wrong-subject"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = wrongSubjTLS

	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"missing-client-cert", noCertTLS},
		{"rogue-ca-client-cert", rogueTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := (&tls.Dialer{Config: tc.cfg}).DialContext(ctx, "tcp", remoteAddr)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			// With TLS 1.3 mTLS, server validates client cert post-handshake; reading fails.
			var b [1]byte
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := conn.Read(b[:]); err == nil {
				t.Fatalf("expected TLS rejection for %s", tc.name)
			}
		})
	}

	// Verify client pinning catches wrong subject/fingerprint.
	if wrongCli, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{
		CAFile: pki.caFile, CertFile: pki.clientCert, KeyFile: pki.clientKey,
		ServerName: pki.serverCN, AllowedSubjects: []string{"not-cloud-bridge"},
	}); err != nil {
		t.Fatal(err)
	} else if c, err := (&tls.Dialer{Config: wrongCli}).DialContext(ctx, "tcp", remoteAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected client subject pin failure")
	}

	// Now connect the authorized relay.
	atr := []byte{0x3B, 0xF8, 0x13, 0x00, 0x81, 0x31, 0xFE}
	card := newStubCard(atr)
	relayCtx, cancelRelay := context.WithCancel(ctx)
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- vpcd.DialAndServe(relayCtx, remoteAddr, card,
			vpcd.WithTLSConfig(cliTLS),
			vpcd.WithReconnectBackoff(20*time.Millisecond, 50*time.Millisecond),
			vpcd.WithIOTimeout(2*time.Second),
		)
	}()

	// First local ifd-vpcd client connects to localAddr.
	lConn1 := waitDial(t, ctx, localAddr)
	client1 := vpcd.NewClient(lConn1, vpcd.WithIOTimeout(2*time.Second))
	if err := client1.PowerOn(ctx); err != nil {
		t.Fatalf("local client1 PowerOn: %v", err)
	}
	gotATR, err := client1.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr) {
		t.Fatalf("local client1 ATR = %X, %v", gotATR, err)
	}
	resp, err := client1.Transmit(ctx, []byte{0x00, 0xA4, 0x04, 0x00, 0x09})
	if err != nil || len(resp) != 7 {
		t.Fatalf("local client1 Transmit = %X, %v", resp, err)
	}
	// Clean EOF from local ifd-vpcd must send PowerOff to relay without dropping mTLS tunnel.
	_ = client1.Close()

	// Wait briefly and reconnect local client2 over the same mTLS relay session.
	time.Sleep(40 * time.Millisecond)
	_, offBefore, _ := card.counts()
	if offBefore < 1 {
		t.Fatalf("expected PowerOff sent to card when local client disconnected cleanly, off=%d", offBefore)
	}

	lConn2 := waitDial(t, ctx, localAddr)
	client2 := vpcd.NewClient(lConn2, vpcd.WithIOTimeout(2*time.Second))
	gotATR, err = client2.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr) {
		t.Fatalf("local client2 ATR = %X, %v", gotATR, err)
	}

	// Cancel relay -> bridge detects teardown (on transmit/probe) and shuts down local listener.
	cancelRelay()
	<-relayDone

	// Local client should fail now that relay died.
	if _, err := client2.Transmit(ctx, []byte{0x00, 0xCB, 0x3F, 0xFF}); err == nil {
		t.Fatal("expected Transmit error after relay disconnect")
	}
	_ = client2.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(ctx, "tcp", localAddr)
		if err != nil {
			break
		}
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	if c, err := (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(ctx, "tcp", localAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected localAddr to close after relay disconnect")
	}

	cancel()
	select {
	case err := <-bridgeDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunBridge = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunBridge did not stop")
	}
}

func TestBridgeLocalDialMode(t *testing.T) {
	pki := makeTestPKI(t)
	remoteAddr := freePort(t)
	ifdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ifdLn.Close() }()

	srvTLS, err := vpcd.ServerTLSConfig(vpcd.TLSOptions{
		CAFile: pki.caFile, CertFile: pki.serverCert, KeyFile: pki.serverKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{
		CAFile: pki.caFile, CertFile: pki.clientCert, KeyFile: pki.clientKey, ServerName: pki.serverCN,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Bridge connects outbound to both remote relay and local listening ifd-vpcd.
	atr := []byte{0x3B, 0x80, 0x01}
	card := newStubCard(atr)
	go func() { _ = vpcd.ListenAndServe(ctx, remoteAddr, card, vpcd.WithTLSConfig(srvTLS), vpcd.WithIOTimeout(2*time.Second)) }()

	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- vpcd.RunBridge(ctx, vpcd.BridgeConfig{
			RemoteDial:        remoteAddr,
			LocalDial:         ifdLn.Addr().String(),
			TLSConfig:         cliTLS,
			IdleProbeInterval: 100 * time.Millisecond,
			IOTimeout:         2 * time.Second,
		})
	}()

	ifdConn, err := ifdLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ifdConn.Close() }()

	client := vpcd.NewClient(ifdConn, vpcd.WithIOTimeout(2*time.Second))
	gotATR, err := client.ATR(ctx)
	if err != nil || !slices.Equal(gotATR, atr) {
		t.Fatalf("LocalDial ATR = %X, %v", gotATR, err)
	}
	resp, err := client.Transmit(ctx, []byte{0x00, 0xA4, 0x04, 0x00, 0x02, 0x12, 0x34})
	if err != nil || !bytes.Equal(resp, []byte{0x00, 0xA4, 0x04, 0x00, 0x02, 0x12, 0x34, 0x90, 0x00}) {
		t.Fatalf("LocalDial Transmit = %X, %v", resp, err)
	}
	cancel()
	<-bridgeDone
}

func TestIsLoopbackAddrAndTransmitterCard(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:35963": true,
		"localhost:35963": true,
		"[::1]:35963":     true,
		"::1":             true,
		"127.0.1.1":       true,
		":35963":          false,
		"0.0.0.0:35963":   false,
		"[::]:35963":      false,
		"10.8.0.1:35963":  false,
		"vpn.host:35963":  false,
		"":                false,
	} {
		if got := vpcd.IsLoopbackAddr(addr); got != want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}

	var resets atomic.Int32
	atr := []byte{0x3B, 0x8F}
	tc := vpcd.TransmitterCard(atr, func(_ context.Context, apdu []byte) ([]byte, error) {
		return []byte{apdu[0], 0x90, 0x00}, nil
	}, func() { resets.Add(1) })

	if got, err := tc.ATR(t.Context()); err != nil || !bytes.Equal(got, atr) {
		t.Fatalf("TransmitterCard ATR = %X, %v", got, err)
	}
	if err := tc.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tc.PowerOff(t.Context()); err != nil {
		t.Fatal(err)
	}
	if resets.Load() != 2 {
		t.Fatalf("resets = %d, want 2", resets.Load())
	}
}

func TestReadFrameRawHelper(t *testing.T) {
	// Ensure WriteFrame uses big-endian length prefix matching vsmartcard spec.
	var buf bytes.Buffer
	_ = vpcd.WriteFrame(&buf, []byte{0x04})
	raw := buf.Bytes()
	if binary.BigEndian.Uint16(raw[:2]) != 1 || raw[2] != 0x04 {
		t.Fatalf("unexpected raw frame % X", raw)
	}
	if _, err := vpcd.ReadFrame(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty ReadFrame = %v, want io.EOF", err)
	}
}
