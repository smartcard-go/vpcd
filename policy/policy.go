// Package policy wraps a [vpcd.Card] with an SP 800-73-5 PIV APDU firewall,
// slot scoping, PIN lockout protection, audit logging, and secret-redacted
// APDU tracing.
package policy

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/vpcd"
)

// Mode controls which APDUs [Card] permits to reach the underlying smart card.
type Mode int

const (
	// ModePIV allows only read-only PIV discovery/certificates, cardholder PIN
	// verification, and cryptographic operations (GENERAL AUTHENTICATE) on
	// certificate-holding PIV key slots. Administrative commands (0x9B, PUT DATA,
	// GENERATE KEY PAIR, CHANGE REFERENCE DATA, RESET RETRY COUNTER) and
	// non-PIV applets are blocked.
	ModePIV Mode = iota

	// ModePIVAdmin permits standard PIV operations plus PIV administrative
	// management (0x9B admin auth, PUT DATA, GENERATE KEY PAIR, PIN/PUK changes)
	// while still enforcing PIV AID isolation, canonical CLA checks, optional
	// slot scoping, and PIN lockout protection.
	ModePIVAdmin

	// ModePassthrough forwards all APDUs without filtering while retaining
	// structured audit logging and secret-redacted APDU tracing.
	ModePassthrough
)

// String returns the canonical CLI/config name of m.
func (m Mode) String() string {
	switch m {
	case ModePIV:
		return "piv"
	case ModePIVAdmin:
		return "piv-admin"
	case ModePassthrough:
		return "passthrough"
	default:
		return fmt.Sprintf("mode(%d)", int(m))
	}
}

// ParseMode parses a policy mode name ("piv", "piv-admin", or "passthrough").
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "piv":
		return ModePIV, nil
	case "piv-admin", "admin":
		return ModePIVAdmin, nil
	case "passthrough":
		return ModePassthrough, nil
	default:
		return ModePIV, fmt.Errorf("policy: unknown mode %q (want piv, piv-admin, or passthrough)", s)
	}
}

// Config configures a PIV APDU policy wrapper created by [New].
type Config struct {
	// Mode selects the APDU filtering profile (default: [ModePIV]).
	Mode Mode

	// AllowedSlots optionally restricts GENERAL AUTHENTICATE key operations to
	// the listed PIV slots (for example 9A, 9D). When empty, all 24
	// certificate-holding SP 800-73-5 slots are allowed.
	AllowedSlots []piv.Slot

	// MinPINRetries blocks non-empty VERIFY attempts once the card's remaining
	// PIN retries drop to or below this threshold, preventing permanent lockout.
	// Zero disables lockout protection. Use [DefaultMinPINRetries] (or leave
	// untouched via [DefaultConfig]) unless overriding explicitly.
	MinPINRetries int

	// DisablePINLockoutGuard explicitly disables the MinPINRetries check even
	// when MinPINRetries is 0. When false and MinPINRetries == 0, [New] leaves
	// MinPINRetries at 1 to protect tokens by default.
	DisablePINLockoutGuard bool

	// Logger receives structured audit logs for power/reset/APDU decisions.
	// Secret payloads (PINs, PUKs, keys) are never logged.
	Logger *slog.Logger

	// Trace receives human-readable APDU traces with sensitive payloads redacted.
	Trace io.Writer
}

// DefaultMinPINRetries stops non-empty VERIFY attempts when 1 retry remains.
const DefaultMinPINRetries = 1

// DefaultConfig returns a hardened default policy configuration.
func DefaultConfig() Config {
	return Config{
		Mode:          ModePIV,
		MinPINRetries: DefaultMinPINRetries,
	}
}

var (
	pivAIDPrefix    = []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00}
	apduChainingCLA = byte(0x10)
)

// Card wraps an inner [vpcd.Card] with APDU policy enforcement, PIN lockout
// protection, structured audit logging, and secret-redacting APDU tracing.
type Card struct {
	inner        vpcd.Card
	mode         Mode
	allowedSlots map[piv.Slot]struct{}
	minRetries   int
	logger       *slog.Logger
	trace        io.Writer

	mu              sync.Mutex
	pivSelected     bool
	chainActive     bool
	chainINS        byte
	chainP1         byte
	chainP2         byte
	pinRetries      map[byte]int
	traceSecretResp bool
}

var (
	_ vpcd.Card   = (*Card)(nil)
	_ vpcd.Waiter = (*Card)(nil)
)

// New wraps inner with the security policy defined by cfg.
func New(inner vpcd.Card, cfg Config) *Card {
	var allowed map[piv.Slot]struct{}
	if len(cfg.AllowedSlots) > 0 {
		allowed = make(map[piv.Slot]struct{}, len(cfg.AllowedSlots))
		for _, s := range cfg.AllowedSlots {
			allowed[s] = struct{}{}
		}
	}
	minRetries := cfg.MinPINRetries
	if minRetries < 0 {
		minRetries = 0
	}
	if minRetries == 0 && !cfg.DisablePINLockoutGuard {
		minRetries = DefaultMinPINRetries
	}
	return &Card{
		inner:        inner,
		mode:         cfg.Mode,
		allowedSlots: allowed,
		minRetries:   minRetries,
		logger:       cfg.Logger,
		trace:        cfg.Trace,
		pinRetries:   make(map[byte]int),
	}
}

// WaitPresent delegates to inner if inner implements [vpcd.Waiter].
func (c *Card) WaitPresent(ctx context.Context) error {
	if w, ok := c.inner.(vpcd.Waiter); ok {
		return w.WaitPresent(ctx)
	}
	return nil
}

// PowerOn powers on the inner card.
func (c *Card) PowerOn(ctx context.Context) error {
	err := c.inner.PowerOn(ctx)
	c.logLifecycle("power_on", err)
	return err
}

// PowerOff powers off the inner card and clears cached selection/retry state.
func (c *Card) PowerOff(ctx context.Context) error {
	c.mu.Lock()
	c.resetStateLocked()
	c.mu.Unlock()
	err := c.inner.PowerOff(ctx)
	c.logLifecycle("power_off", err)
	return err
}

// Reset resets the inner card and clears cached selection/retry state.
func (c *Card) Reset(ctx context.Context) error {
	c.mu.Lock()
	c.resetStateLocked()
	c.mu.Unlock()
	err := c.inner.Reset(ctx)
	c.logLifecycle("reset", err)
	return err
}

// ATR returns the inner card's ATR.
func (c *Card) ATR(ctx context.Context) ([]byte, error) {
	return c.inner.ATR(ctx)
}

func (c *Card) resetStateLocked() {
	c.pivSelected = false
	c.chainActive = false
	c.chainINS = 0
	c.chainP1 = 0
	c.chainP2 = 0
	c.traceSecretResp = false
	clear(c.pinRetries)
}

// Transmit inspects apdu against the configured policy, optionally forwards it
// to the inner card, records audit logs and redacted traces, and returns the
// response APDU.
func (c *Card) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rawCopy := bytes.Clone(apdu)
	defer clear(rawCopy)

	cmd, err := iso7816.ParseCommand(rawCopy)
	if err != nil {
		resp := statusBytes(iso7816.ErrWrongLength)
		if errors.Is(err, iso7816.ErrMalformedCommand) && len(rawCopy) < 4 {
			resp = statusBytes(iso7816.ErrNoPreciseDiagnosis)
		}
		c.traceDeniedLocked(rawCopy, resp)
		c.logAPDU("deny", 0, 0, 0, 0, resp, "malformed APDU", 0)
		return resp, nil
	}

	hideCmd, hideResp := classifyTraceSecrets(cmd)

	if c.mode == ModePassthrough {
		return c.forwardLocked(ctx, cmd, rawCopy, hideCmd, hideResp, "passthrough")
	}

	if denySW, reason, clearChain := c.evaluateLocked(cmd); denySW != 0 {
		if clearChain {
			c.chainActive = false
			c.chainINS, c.chainP1, c.chainP2 = 0, 0, 0
		}
		resp := statusBytes(denySW)
		c.traceRequestLocked(cmd, hideCmd, hideResp)
		c.traceResponseLocked(resp, nil)
		c.logAPDU("deny", cmd.CLA, cmd.INS, cmd.P1, cmd.P2, resp, reason, 0)
		return resp, nil
	}

	if cmd.INS == piv.INSVerify && cmd.P1 == 0x00 && len(cmd.Data) > 0 && c.minRetries > 0 {
		blocked, err := c.enforceLockoutGuardLocked(ctx, cmd.P2)
		if err != nil {
			c.traceRequestLocked(cmd, hideCmd, hideResp)
			c.traceResponseLocked(nil, err)
			c.logAPDU("error", cmd.CLA, cmd.INS, cmd.P1, cmd.P2, nil, err.Error(), 0)
			return nil, err
		}
		if blocked {
			resp := statusBytes(iso7816.ErrAuthenticationBlocked)
			c.traceRequestLocked(cmd, hideCmd, hideResp)
			c.traceResponseLocked(resp, nil)
			c.logAPDU("deny", cmd.CLA, cmd.INS, cmd.P1, cmd.P2, resp, "pin lockout guard", 0)
			return resp, nil
		}
	}

	return c.forwardLocked(ctx, cmd, rawCopy, hideCmd, hideResp, "allowed")
}

func (c *Card) evaluateLocked(cmd iso7816.Command) (deny iso7816.Status, reason string, clearChain bool) {
	if cmd.CLA != 0x00 && cmd.CLA != apduChainingCLA {
		return iso7816.ErrCLANotSupported, "unsupported CLA (logical channel or secure messaging disallowed)", true
	}

	if c.chainActive {
		if cmd.INS != c.chainINS || cmd.P1 != c.chainP1 || cmd.P2 != c.chainP2 {
			return iso7816.ErrConditionsNotSatisfied, "command chaining interrupted", true
		}
	}

	if cmd.INS == piv.INSSelect {
		if cmd.CLA != 0x00 || cmd.P1 != 0x04 || cmd.P2 != 0x00 {
			return iso7816.ErrFileNotFound, "non-DF SELECT blocked", false
		}
		if len(cmd.Data) < len(pivAIDPrefix) || len(cmd.Data) > 16 || !bytes.HasPrefix(cmd.Data, pivAIDPrefix) {
			return iso7816.ErrFileNotFound, "non-PIV applet SELECT blocked", false
		}
		return 0, "", false
	}

	if !c.pivSelected {
		return iso7816.ErrConditionsNotSatisfied, "PIV application not selected", false
	}

	switch cmd.INS {
	case piv.INSGetData:
		if cmd.CLA != 0x00 {
			return iso7816.ErrCLANotSupported, "GET DATA requires CLA 00", false
		}
		if cmd.P1 != 0x3F || cmd.P2 != 0xFF {
			return iso7816.ErrIncorrectP1P2, "GET DATA invalid P1-P2", false
		}
		return 0, "", false

	case piv.INSGetResponse:
		if cmd.CLA != 0x00 || cmd.P1 != 0x00 || cmd.P2 != 0x00 {
			return iso7816.ErrIncorrectP1P2, "GET RESPONSE invalid header", false
		}
		return 0, "", false

	case piv.INSVerify:
		if cmd.CLA != 0x00 {
			return iso7816.ErrCLANotSupported, "VERIFY requires CLA 00", false
		}
		if cmd.P2 != byte(piv.ApplicationPIN) && cmd.P2 != byte(piv.GlobalPIN) {
			return iso7816.ErrSecurityNotSatisfied, "VERIFY key reference blocked", false
		}
		switch {
		case cmd.P1 == 0xFF && len(cmd.Data) == 0:
			return 0, "", false
		case cmd.P1 == 0x00:
			return 0, "", false
		default:
			return iso7816.ErrIncorrectP1P2, "VERIFY invalid P1", false
		}

	case piv.INSGeneralAuthenticate:
		slot := piv.Slot(cmd.P2)
		if slot == piv.SlotSecureMessaging {
			return iso7816.ErrSecurityNotSatisfied, "secure messaging key 04 blocked", c.chainActive
		}
		if slot == piv.SlotAdministration {
			if c.mode != ModePIVAdmin {
				return iso7816.ErrSecurityNotSatisfied, "administration key 9B blocked by PIV policy", c.chainActive
			}
			return 0, "", false
		}
		if _, isCertSlot := slot.CertificateObject(); !isCertSlot {
			return iso7816.ErrSecurityNotSatisfied, fmt.Sprintf("slot %02X disallowed", cmd.P2), c.chainActive
		}
		if c.allowedSlots != nil {
			if _, ok := c.allowedSlots[slot]; !ok {
				return iso7816.ErrSecurityNotSatisfied, fmt.Sprintf("slot %02X outside allowed slots", cmd.P2), c.chainActive
			}
		}
		return 0, "", false

	case piv.INSPutData, piv.INSGenerateKeyPair, piv.INSChangeReference, piv.INSResetRetryCounter:
		if c.mode != ModePIVAdmin {
			return iso7816.ErrSecurityNotSatisfied, fmt.Sprintf("administrative INS %02X blocked by PIV policy", cmd.INS), false
		}
		if cmd.INS == piv.INSGenerateKeyPair && c.allowedSlots != nil {
			slot := piv.Slot(cmd.P2)
			if _, ok := c.allowedSlots[slot]; !ok {
				return iso7816.ErrSecurityNotSatisfied, fmt.Sprintf("GENERATE slot %02X outside allowed slots", cmd.P2), false
			}
		}
		return 0, "", false

	default:
		return iso7816.ErrSecurityNotSatisfied, fmt.Sprintf("INS %02X blocked by PIV policy", cmd.INS), false
	}
}

func (c *Card) enforceLockoutGuardLocked(ctx context.Context, ref byte) (blocked bool, err error) {
	retries, known := c.pinRetries[ref]
	if !known {
		probe := []byte{0x00, piv.INSVerify, 0x00, ref}
		resp, err := c.inner.Transmit(ctx, probe)
		if err != nil {
			return false, err
		}
		c.updateVerifyStateLocked(ref, true, resp)
		clear(resp)
		retries, known = c.pinRetries[ref]
	}
	return known && retries <= c.minRetries, nil
}

func (c *Card) forwardLocked(ctx context.Context, cmd iso7816.Command, rawAPDU []byte, hideCmd, hideResp bool, detail string) ([]byte, error) {
	c.traceRequestLocked(cmd, hideCmd, hideResp)
	start := time.Now()
	resp, err := c.inner.Transmit(ctx, rawAPDU)
	took := time.Since(start)
	c.traceResponseLocked(resp, err)
	if err != nil {
		c.chainActive = false
		c.chainINS, c.chainP1, c.chainP2 = 0, 0, 0
		c.logAPDU("error", cmd.CLA, cmd.INS, cmd.P1, cmd.P2, nil, err.Error(), took)
		return nil, err
	}

	c.updatePostTransmitLocked(cmd, resp)
	c.logAPDU("allow", cmd.CLA, cmd.INS, cmd.P1, cmd.P2, resp, detail, took)
	return resp, nil
}

func (c *Card) updatePostTransmitLocked(cmd iso7816.Command, resp []byte) {
	sw, ok := responseSW(resp)
	if !ok {
		c.chainActive = false
		return
	}

	if cmd.CLA == apduChainingCLA {
		if sw == iso7816.StatusOK {
			c.chainActive = true
			c.chainINS, c.chainP1, c.chainP2 = cmd.INS, cmd.P1, cmd.P2
		} else {
			c.chainActive = false
			c.chainINS, c.chainP1, c.chainP2 = 0, 0, 0
		}
	} else {
		c.chainActive = false
		c.chainINS, c.chainP1, c.chainP2 = 0, 0, 0
	}

	switch cmd.INS {
	case piv.INSSelect:
		if cmd.CLA == 0x00 && cmd.P1 == 0x04 && cmd.P2 == 0x00 && bytes.HasPrefix(cmd.Data, pivAIDPrefix) {
			if sw == iso7816.StatusOK || sw.SW1() == 0x61 {
				c.pivSelected = true
			}
		}
	case piv.INSVerify:
		c.updateVerifyStateLocked(cmd.P2, cmd.P1 == 0x00 && len(cmd.Data) == 0, resp)
	case piv.INSChangeReference, piv.INSResetRetryCounter:
		if sw == iso7816.StatusOK {
			delete(c.pinRetries, cmd.P2)
		}
	}
}

func (c *Card) updateVerifyStateLocked(ref byte, isProbe bool, resp []byte) {
	sw, ok := responseSW(resp)
	if !ok {
		return
	}
	if sw == iso7816.StatusOK {
		if isProbe {
			// Card reports already verified without revealing counter; do not block.
			delete(c.pinRetries, ref)
		} else {
			delete(c.pinRetries, ref)
		}
		return
	}
	if left, failed := sw.RetriesLeft(); failed {
		c.pinRetries[ref] = left
		return
	}
	if sw == iso7816.ErrAuthenticationBlocked {
		c.pinRetries[ref] = 0
	}
}

func classifyTraceSecrets(cmd iso7816.Command) (hideCmd, hideResp bool) {
	switch cmd.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGeneralAuthenticate, piv.INSPutData:
		return true, true
	default:
		return false, false
	}
}

func (c *Card) traceRequestLocked(cmd iso7816.Command, hideCmd, hideResp bool) {
	if c.trace == nil {
		return
	}
	if cmd.INS != piv.INSGetResponse {
		c.traceSecretResp = hideResp
	}
	_, _ = fmt.Fprintf(c.trace, "> %02X %02X %02X %02X%s\n",
		cmd.CLA, cmd.INS, cmd.P1, cmd.P2, formatTraceBytes(cmd.Data, hideCmd))
}

func (c *Card) traceResponseLocked(resp []byte, err error) {
	if c.trace == nil {
		return
	}
	if err != nil {
		_, _ = fmt.Fprintf(c.trace, "< %v\n", err)
		return
	}
	if n := len(resp); n >= 2 {
		sw := uint16(resp[n-2])<<8 | uint16(resp[n-1])
		_, _ = fmt.Fprintf(c.trace, "<%s %04X\n", formatTraceBytes(resp[:n-2], c.traceSecretResp), sw)
	}
}

func (c *Card) traceDeniedLocked(raw, resp []byte) {
	if c.trace == nil {
		return
	}
	c.traceSecretResp = false
	_, _ = fmt.Fprintf(c.trace, "> (%d bytes, malformed)\n", len(raw))
	c.traceResponseLocked(resp, nil)
}

func formatTraceBytes(b []byte, secret bool) string {
	switch {
	case len(b) == 0:
		return ""
	case secret:
		return fmt.Sprintf(" (%d bytes, secret)", len(b))
	default:
		return " " + strings.ToUpper(hex.EncodeToString(b))
	}
}

func (c *Card) logLifecycle(op string, err error) {
	if c.logger == nil {
		return
	}
	if err != nil {
		c.logger.Warn("vpcd card lifecycle", slog.String("op", op), slog.String("error", err.Error()))
		return
	}
	c.logger.Info("vpcd card lifecycle", slog.String("op", op))
}

func (c *Card) logAPDU(decision string, cla, ins, p1, p2 byte, resp []byte, reason string, took time.Duration) {
	if c.logger == nil {
		return
	}
	swStr := ""
	if sw, ok := responseSW(resp); ok {
		swStr = fmt.Sprintf("%04X", uint16(sw))
	}
	attrs := []any{
		slog.String("decision", decision),
		slog.String("mode", c.mode.String()),
		slog.String("cla", fmt.Sprintf("%02X", cla)),
		slog.String("ins", fmt.Sprintf("%02X", ins)),
		slog.String("p1", fmt.Sprintf("%02X", p1)),
		slog.String("p2", fmt.Sprintf("%02X", p2)),
	}
	if swStr != "" {
		attrs = append(attrs, slog.String("sw", swStr))
	}
	if took > 0 {
		attrs = append(attrs, slog.Duration("took", took))
	}
	if reason != "" {
		attrs = append(attrs, slog.String("reason", reason))
	}
	if decision == "deny" {
		c.logger.Warn("vpcd apdu", attrs...)
		return
	}
	if decision == "error" {
		c.logger.Error("vpcd apdu", attrs...)
		return
	}
	c.logger.Debug("vpcd apdu", attrs...)
}

func statusBytes(sw iso7816.Status) []byte {
	return []byte{sw.SW1(), sw.SW2()}
}

func responseSW(resp []byte) (iso7816.Status, bool) {
	n := len(resp)
	if n < 2 {
		return 0, false
	}
	return iso7816.Status(uint16(resp[n-2])<<8 | uint16(resp[n-1])), true
}
