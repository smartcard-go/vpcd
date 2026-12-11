package pcscrelay_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	"github.com/smartcard-go/vpcd"
	"github.com/smartcard-go/vpcd/pcscrelay"
	"github.com/smartcard-go/vpcd/policy"
)

func TestPCSCRelayCardLifecycleAndWatch(t *testing.T) {
	ctx := t.Context()
	pivCard := pivtest.NewCard()
	atr := pcsc.ATR("\x3B\xF8\x13\x00\x00\x81\x31\xFE")

	svc := pcsctest.Use(t)
	readerName := pcsc.Reader("Virtual USB Reader 0")
	svc.AddReader(readerName, &pcsctest.Card{
		ATR:     atr,
		Respond: pivCard.Respond,
	})

	relay := pcscrelay.New(readerName, pcscrelay.WithShareMode(pcsc.Exclusive))
	defer func() { _ = relay.Close() }()

	gotATR, err := relay.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr.Bytes()) {
		t.Fatalf("unpowered ATR = %X, %v", gotATR, err)
	}
	if err := relay.PowerOn(ctx); err != nil {
		t.Fatalf("PowerOn: %v", err)
	}
	resp, err := relay.Transmit(ctx, []byte{0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00})
	if err != nil || len(resp) < 2 || resp[len(resp)-2] != 0x90 {
		t.Fatalf("Transmit SELECT = %X, %v", resp, err)
	}
	if err := relay.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := relay.PowerOff(ctx); err != nil {
		t.Fatalf("PowerOff: %v", err)
	}

	// Start background watcher and wait for initial card sync.
	stopWatch := relay.StartWatch(ctx)
	defer stopWatch()

	waitCtx, cancelWait := context.WithTimeout(ctx, 2*time.Second)
	defer cancelWait()
	if err := relay.WaitPresent(waitCtx); err != nil {
		t.Fatalf("WaitPresent with card present: %v", err)
	}

	// Unpowered ATR comes from watch cache.
	gotATR, err = relay.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr.Bytes()) {
		t.Fatalf("watch ATR = %X, %v", gotATR, err)
	}

	// Physical removal tears down watch state and returns ErrCardRemoved.
	svc.SetCard(readerName, nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, err = relay.ATR(ctx)
		if errors.Is(err, vpcd.ErrCardRemoved) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !errors.Is(err, vpcd.ErrCardRemoved) {
		t.Fatalf("expected ErrCardRemoved after SetCard(nil), got %v", err)
	}

	// Reinsertion unblocks WaitPresent.
	presentDone := make(chan error, 1)
	go func() {
		wCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		presentDone <- relay.WaitPresent(wCtx)
	}()

	time.Sleep(40 * time.Millisecond)
	svc.SetCard(readerName, &pcsctest.Card{ATR: atr, Respond: pivCard.Respond})

	select {
	case err := <-presentDone:
		if err != nil {
			t.Fatalf("WaitPresent after reinsertion: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitPresent did not unblock after reinsertion")
	}
}

func TestEndToEndPIVOverBridgeMTLSAndPCSCRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// 1. Set up in-memory PIV card with P-256 auth (9A) and key-management (9D) keys.
	pivCard := pivtest.NewCard()
	pivCard.SetPIN("654321", 3)
	pivCard.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	pivCard.GenerateKey(piv.SlotKeyManagement, piv.ECCP256)

	atr := pcsc.ATR("\x3B\xF8\x13\x00\x00\x81\x31\xFE\x15\x59\x75\x62\x69\x6B\x65\x79")
	svc := pcsctest.Use(t)
	readerName := pcsc.Reader("SmartCard Reader 0")
	svc.AddReader(readerName, &pcsctest.Card{
		ATR:     atr,
		Respond: pivCard.Respond,
	})

	// 2. Build ephemeral TLS 1.3 mTLS certs.
	dir := t.TempDir()
	genKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	writePair := func(name string, der []byte, key *ecdsa.PrivateKey) (string, string) {
		certPath := filepath.Join(dir, name+".crt")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if key == nil {
			return certPath, ""
		}
		kder, _ := x509.MarshalECPrivateKey(key)
		keyPath := filepath.Join(dir, name+".key")
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath
	}

	caKey := genKey()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caFile, _ := writePair("ca", caDER, nil)

	srvKey := genKey()
	srvDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "bridge"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"bridge"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, &srvKey.PublicKey, caKey)
	srvCert, srvKeyFile := writePair("srv", srvDER, srvKey)

	cliKey := genKey()
	cliDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "relay"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, caCert, &cliKey.PublicKey, caKey)
	cliCert, cliKeyFile := writePair("cli", cliDER, cliKey)

	srvTLS, err := vpcd.ServerTLSConfig(vpcd.TLSOptions{CAFile: caFile, CertFile: srvCert, KeyFile: srvKeyFile, AllowedSubjects: []string{"relay"}})
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{CAFile: caFile, CertFile: cliCert, KeyFile: cliKeyFile, ServerName: "bridge", AllowedSubjects: []string{"bridge"}})
	if err != nil {
		t.Fatal(err)
	}

	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	bridgeRemote := freeAddr()
	bridgeLocal := freeAddr()

	// 3. Start bridge (RemoteListen mTLS + LocalListen loopback) & relay (pcscrelay + policy + DialAndServe).
	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- vpcd.RunBridge(ctx, vpcd.BridgeConfig{
			RemoteListen:      bridgeRemote,
			LocalListen:       bridgeLocal,
			TLSConfig:         srvTLS,
			IdleProbeInterval: 100 * time.Millisecond,
			IOTimeout:         2 * time.Second,
		})
	}()

	relayCard := pcscrelay.New(readerName)
	stopWatch := relayCard.StartWatch(ctx)
	defer stopWatch()
	defer func() { _ = relayCard.Close() }()

	polCard := policy.New(relayCard, policy.Config{
		Mode:          policy.ModePIV,
		MinPINRetries: 1,
	})

	relayDone := make(chan error, 1)
	go func() {
		relayDone <- vpcd.DialAndServe(ctx, bridgeRemote, polCard,
			vpcd.WithTLSConfig(cliTLS),
			vpcd.WithReconnectBackoff(20*time.Millisecond, 50*time.Millisecond),
			vpcd.WithIOTimeout(2*time.Second),
		)
	}()

	// 4. Connect vpcd.Client (simulating ifd-vpcd on the cloud server) and drive real piv.Card over the stack.
	var localConn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, dialErr := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp", bridgeLocal)
		if dialErr == nil {
			localConn = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if localConn == nil {
		t.Fatal("timed out waiting for bridge local listener")
	}
	defer func() { _ = localConn.Close() }()

	vpcdClient := vpcd.NewClient(localConn, vpcd.WithIOTimeout(2*time.Second))
	if err := vpcdClient.PowerOn(ctx); err != nil {
		t.Fatalf("PowerOn: %v", err)
	}
	gotATR, err := vpcdClient.ATR(ctx)
	if err != nil || !bytes.Equal(gotATR, atr.Bytes()) {
		t.Fatalf("ATR = %X, %v", gotATR, err)
	}

	c, err := piv.Select(ctx, vpcdClient)
	if err != nil {
		t.Fatalf("piv.Select over vpcd: %v", err)
	}

	cert9A, err := c.Certificate(ctx, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("Certificate(9A): %v", err)
	}
	cert9D, err := c.Certificate(ctx, piv.SlotKeyManagement)
	if err != nil {
		t.Fatalf("Certificate(9D): %v", err)
	}

	if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("654321")); err != nil {
		t.Fatalf("VerifyPIN: %v", err)
	}

	// Sign with 9A ECDSA P-256 across the full stack.
	k9A, err := c.KeyFor(piv.SlotAuthentication, cert9A.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("cloud ssh agent sign via vpcd"))
	sig, err := k9A.Sign(ctx, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("9A Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(cert9A.PublicKey.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("ECDSA signature failed verification")
	}

	// Key agreement (ECDH) with 9D across the full stack.
	k9D, err := c.KeyFor(piv.SlotKeyManagement, cert9D.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ephem, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cardSecret, err := k9D.ECDH(ctx, ephem.PublicKey())
	if err != nil {
		t.Fatalf("9D ECDH: %v", err)
	}
	cardECDHPub, err := cert9D.PublicKey.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	peerSecret, err := ephem.ECDH(cardECDHPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cardSecret, peerSecret) {
		t.Fatal("9D ECDH shared secrets differ")
	}

	// Admin operations must be blocked by policy before touching pivtest.Card.
	if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("AuthenticateAdministrator = %v, want ErrSecurityNotSatisfied", err)
	}
	if _, err := c.GenerateKey(ctx, piv.SlotAuthentication, piv.ECCP256); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("GenerateKey = %v, want ErrSecurityNotSatisfied", err)
	}

	// Wrong PINs stop at 1 retry remaining on pivtest.Card.
	_ = c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")) // 3 -> 2
	_ = c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")) // 2 -> 1
	if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")); !errors.Is(err, piv.ErrBlocked) {
		t.Fatalf("3rd wrong PIN = %v, want piv.ErrBlocked", err)
	}
	if pivCard.Retries(piv.ApplicationPIN) != 1 {
		t.Fatalf("pivCard retries = %d, want 1 preserved by lockout guard", pivCard.Retries(piv.ApplicationPIN))
	}

	cancel()
	<-relayDone
	<-bridgeDone
}
