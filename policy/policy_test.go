package policy_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	"github.com/smartcard-go/vpcd"
	"github.com/smartcard-go/vpcd/policy"
)

type spyCard struct {
	inner vpcd.Card
	calls atomic.Int32
}

func (s *spyCard) PowerOn(ctx context.Context) error  { return s.inner.PowerOn(ctx) }
func (s *spyCard) PowerOff(ctx context.Context) error { return s.inner.PowerOff(ctx) }
func (s *spyCard) Reset(ctx context.Context) error    { return s.inner.Reset(ctx) }
func (s *spyCard) ATR(ctx context.Context) ([]byte, error) {
	return s.inner.ATR(ctx)
}
func (s *spyCard) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.inner.Transmit(ctx, apdu)
}

func wrapPIVTest(card *pivtest.Card, cfg policy.Config) (*policy.Card, *spyCard) {
	base := vpcd.TransmitterCard([]byte{0x3B, 0xF8, 0x13}, card.Transmit, card.Reset)
	spy := &spyCard{inner: base}
	return policy.New(spy, cfg), spy
}

func assertSW(t *testing.T, resp []byte, want iso7816.Status) {
	t.Helper()
	if len(resp) < 2 {
		t.Fatalf("short response %X, want %04X", resp, uint16(want))
	}
	got := iso7816.Status(uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1]))
	if got != want {
		t.Fatalf("status word = %04X (%s), want %04X (%s)", uint16(got), got, uint16(want), want)
	}
}

func TestModePIVFirewallAndChaining(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	rsaSigner, _ := card.GenerateKey(piv.SlotAuthentication, piv.RSA2048)
	card.GenerateKey(piv.SlotSignature, piv.ECCP256)
	card.SetPIN("654321", 3)

	pol, spy := wrapPIVTest(card, policy.Config{
		Mode:         policy.ModePIV,
		AllowedSlots: []piv.Slot{piv.SlotAuthentication},
	})

	// Non-SELECT command before PIV SELECT fails with 6985 without touching inner card.
	beforeCalls := spy.calls.Load()
	resp, err := pol.Transmit(ctx, []byte{0x00, piv.INSGetData, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.ErrConditionsNotSatisfied)
	if spy.calls.Load() != beforeCalls {
		t.Fatal("command before SELECT reached inner card")
	}

	// Non-PIV SELECT (OpenPGP & YubiKey management AID) blocked cleanly with 6A82.
	for _, aid := range [][]byte{
		{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01},
		{0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17},
	} {
		apdu := append([]byte{0x00, 0xA4, 0x04, 0x00, byte(len(aid))}, aid...)
		apdu = append(apdu, 0x00)
		resp, err := pol.Transmit(ctx, apdu)
		if err != nil {
			t.Fatal(err)
		}
		assertSW(t, resp, iso7816.ErrFileNotFound)
	}
	if spy.calls.Load() != beforeCalls {
		t.Fatal("non-PIV SELECT reached inner card")
	}

	// 11-byte versioned PIV SELECT works too.
	sel11 := []byte{0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00}
	resp, err = pol.Transmit(ctx, sel11)
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.StatusOK)

	// Full piv SDK usage through policy card (short APDU chaining >255B RSA signature on 9A).
	c, err := piv.Select(ctx, pol)
	if err != nil {
		t.Fatalf("piv.Select: %v", err)
	}
	if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("654321")); err != nil {
		t.Fatalf("VerifyPIN: %v", err)
	}
	cert, err := c.Certificate(ctx, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("Certificate(9A): %v", err)
	}
	key, err := c.KeyFor(piv.SlotAuthentication, cert.PublicKey)
	if err != nil {
		t.Fatalf("KeyFor(9A): %v", err)
	}
	digest := sha256.Sum256([]byte("hello remote piv over vpcd"))
	sig, err := key.Sign(ctx, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("RSA-2048 Sign via policy chain: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(rsaSigner.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("RSA signature verify: %v", err)
	}

	// Disallowed slot (9C is valid cert slot, but AllowedSlots only allows 9A).
	if _, err := c.Certificate(ctx, piv.SlotSignature); err != nil {
		t.Fatalf("reading 9C cert: %v", err)
	}
	callsBeforeDeny := spy.calls.Load()
	sigKey, err := c.KeyFor(piv.SlotSignature, card.Key(piv.SlotSignature).Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sigKey.Sign(ctx, digest[:], crypto.SHA256); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("signing on disallowed 9C = %v, want ErrSecurityNotSatisfied", err)
	}
	if spy.calls.Load() != callsBeforeDeny {
		t.Fatal("disallowed slot command reached inner card")
	}

	// Blocked admin operations in ModePIV.
	if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("AuthenticateAdministrator = %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.PutCertificate(ctx, piv.SlotAuthentication, cert); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("PutCertificate = %v, want ErrSecurityNotSatisfied", err)
	}
	if _, err := c.GenerateKey(ctx, piv.SlotAuthentication, piv.ECCP256); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("GenerateKey = %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.ChangePIN(ctx, piv.ApplicationPIN, []byte("654321"), []byte("111111")); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("ChangePIN = %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.UnblockPIN(ctx, []byte("12345678"), []byte("111111")); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("UnblockPIN = %v, want ErrSecurityNotSatisfied", err)
	}

	// Block Secure Messaging / logical channel / proprietary CLAs.
	for _, badCLA := range []byte{0x0C, 0x01, 0x80} {
		resp, err := pol.Transmit(ctx, []byte{badCLA, piv.INSGetData, 0x3F, 0xFF})
		if err != nil {
			t.Fatal(err)
		}
		assertSW(t, resp, iso7816.ErrCLANotSupported)
	}

	// Mid-chain slot switching must fail with 6985 and abort the chain.
	chunk1 := []byte{0x10, piv.INSGeneralAuthenticate, byte(piv.ECCP256), byte(piv.SlotAuthentication), 0x04, 0x7C, 0x02, 0x81, 0x00}
	resp, err = pol.Transmit(ctx, chunk1)
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.StatusOK)

	chunk2WrongSlot := []byte{0x00, piv.INSGeneralAuthenticate, byte(piv.ECCP256), byte(piv.SlotSignature), 0x02, 0x82, 0x00}
	resp, err = pol.Transmit(ctx, chunk2WrongSlot)
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.ErrConditionsNotSatisfied)

	// SM slot 0x04 is always rejected.
	resp, err = pol.Transmit(ctx, []byte{0x00, piv.INSGeneralAuthenticate, 0x27, byte(piv.SlotSecureMessaging), 0x02, 0x7C, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.ErrSecurityNotSatisfied)

	// Reset clears selection so non-SELECT fails again.
	if err := pol.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	resp, err = pol.Transmit(ctx, []byte{0x00, piv.INSVerify, 0x00, byte(piv.ApplicationPIN)})
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.ErrConditionsNotSatisfied)
}

func TestPINLockoutGuard(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	card.SetPIN("654321", 3)

	pol, _ := wrapPIVTest(card, policy.Config{
		Mode:          policy.ModePIV,
		MinPINRetries: 1,
	})
	c, err := piv.Select(ctx, pol)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong PIN #1 -> card goes from 3 -> 2 retries.
	err = c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000"))
	if vs, ok := piv.VerificationStatusOf(err); !ok || vs.Retries != 2 {
		t.Fatalf("after 1st wrong PIN: err=%v, status=%+v", err, vs)
	}

	// Wrong PIN #2 -> card goes from 2 -> 1 retry.
	err = c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000"))
	if vs, ok := piv.VerificationStatusOf(err); !ok || vs.Retries != 1 {
		t.Fatalf("after 2nd wrong PIN: err=%v, status=%+v", err, vs)
	}

	// 3rd attempt MUST be blocked before reaching the physical card, preserving retry=1.
	err = c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000"))
	if !errors.Is(err, piv.ErrBlocked) {
		t.Fatalf("3rd attempt = %v, want piv.ErrBlocked", err)
	}
	if card.Retries(piv.ApplicationPIN) != 1 {
		t.Fatalf("card retries dropped to %d; lockout guard failed", card.Retries(piv.ApplicationPIN))
	}

	// Test pre-probe when a card is inserted ALREADY at 1 retry remaining.
	lowCard := pivtest.NewCard()
	lowCard.SetPIN("654321", 1)
	lowPol, _ := wrapPIVTest(lowCard, policy.DefaultConfig())
	lc, err := piv.Select(ctx, lowPol)
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")); !errors.Is(err, piv.ErrBlocked) {
		t.Fatalf("pre-probe blocked check = %v, want piv.ErrBlocked", err)
	}
	if lowCard.Retries(piv.ApplicationPIN) != 1 {
		t.Fatalf("card already at 1 retry was decremented to %d", lowCard.Retries(piv.ApplicationPIN))
	}

	// Valid PIN clears low retry cache so a subsequent bad PIN resets cleanly from 3->2.
	resetCard := pivtest.NewCard()
	resetCard.SetPIN("654321", 3)
	rPol, _ := wrapPIVTest(resetCard, policy.DefaultConfig())
	rc, err := piv.Select(ctx, rPol)
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")) // 3 -> 2
	if err := rc.VerifyPIN(ctx, piv.ApplicationPIN, []byte("654321")); err != nil {
		t.Fatalf("valid VerifyPIN failed: %v", err)
	}
	err = rc.VerifyPIN(ctx, piv.ApplicationPIN, []byte("000000")) // 3 -> 2
	if vs, ok := piv.VerificationStatusOf(err); !ok || vs.Retries != 2 {
		t.Fatalf("after valid PIN reset, wrong PIN = %v (%+v), want 2 retries left", err, vs)
	}
}

func TestModePIVAdminAndPassthrough(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	pol, _ := wrapPIVTest(card, policy.Config{
		Mode:          policy.ModePIVAdmin,
		MinPINRetries: 1,
	})
	c, err := piv.Select(ctx, pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatalf("ModePIVAdmin AuthenticateAdministrator: %v", err)
	}
	pub, err := c.GenerateKey(ctx, piv.SlotKeyManagement, piv.ECCP256)
	if err != nil || pub == nil {
		t.Fatalf("ModePIVAdmin GenerateKey: %v", err)
	}
	if err := c.ChangePIN(ctx, piv.ApplicationPIN, []byte("123456"), []byte("654321")); err != nil {
		t.Fatalf("ModePIVAdmin ChangePIN: %v", err)
	}

	// Non-PIV AID still blocked in ModePIVAdmin.
	resp, err := pol.Transmit(ctx, []byte{0x00, 0xA4, 0x04, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	assertSW(t, resp, iso7816.ErrFileNotFound)

	// Passthrough mode forwards arbitrary non-PIV APDU unmodified.
	var sawNonPIV bool
	raw := vpcd.TransmitterCard([]byte{0x3B, 0x00}, func(_ context.Context, apdu []byte) ([]byte, error) {
		sawNonPIV = len(apdu) > 5 && apdu[5] == 0x11
		return []byte{0xCA, 0xFE, 0x90, 0x00}, nil
	})
	pt := policy.New(raw, policy.Config{Mode: policy.ModePassthrough})
	resp, err = pt.Transmit(ctx, []byte{0x00, 0xA4, 0x04, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if !sawNonPIV || !bytes.Equal(resp, []byte{0xCA, 0xFE, 0x90, 0x00}) {
		t.Fatalf("passthrough did not forward non-PIV APDU (saw=%v resp=%X)", sawNonPIV, resp)
	}
}

func TestAuditLogAndTraceRedactSecrets(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	const secretPIN = "654321"
	card.SetPIN(secretPIN, 3)
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)

	var logBuf, traceBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	pol, _ := wrapPIVTest(card, policy.Config{
		Mode:   policy.ModePIV,
		Logger: logger,
		Trace:  &traceBuf,
	})

	c, err := piv.Select(ctx, pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte(secretPIN)); err != nil {
		t.Fatal(err)
	}
	cert, err := c.Certificate(ctx, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	key, err := c.KeyFor(piv.SlotAuthentication, cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("secret-redaction-test"))
	if _, err := key.Sign(ctx, digest[:], crypto.SHA256); err != nil {
		t.Fatal(err)
	}

	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secretPIN)))
	for name, output := range map[string]string{
		"audit log": logBuf.String(),
		"trace":     traceBuf.String(),
	} {
		if strings.Contains(output, secretPIN) || strings.Contains(strings.ToUpper(output), secretHex) {
			t.Fatalf("%s leaked PIN bytes:\n%s", name, output)
		}
	}
	if !strings.Contains(traceBuf.String(), "secret)") {
		t.Fatalf("expected secret redaction marker in trace:\n%s", traceBuf.String())
	}
}
