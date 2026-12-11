package vpcd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// DefaultPort is the default TCP port defined by vsmartcard (0x8C7B).
	DefaultPort = 35963

	// MaxPayload is the maximum frame payload length encoded in the 16-bit
	// big-endian VPCD length header.
	MaxPayload = 0xFFFF

	// CtrlPowerOff powers down the smart card. Expects no wire response.
	CtrlPowerOff byte = 0x00

	// CtrlPowerOn powers up the smart card. Expects no wire response.
	CtrlPowerOn byte = 0x01

	// CtrlReset resets the smart card. Expects no wire response.
	CtrlReset byte = 0x02

	// CtrlGetATR requests the card's ATR. Expects an ATR frame in response;
	// an empty (zero-length) frame reports that no card is present.
	CtrlGetATR byte = 0x04
)

var (
	// ErrCardRemoved reports that no smart card is present or the card was removed.
	ErrCardRemoved = errors.New("vpcd: card removed")

	// ErrProtocol reports a malformed or desynchronized VPCD wire exchange.
	ErrProtocol = errors.New("vpcd: protocol error")

	// ErrUnknownControl reports an unsupported 1-byte VPCD control command.
	ErrUnknownControl = errors.New("vpcd: unknown control command")

	// ErrPayloadTooLarge reports a frame exceeding MaxPayload (65535 bytes).
	ErrPayloadTooLarge = errors.New("vpcd: payload exceeds 65535 bytes")
)

// Card handles virtual smart card lifecycle operations and APDU exchanges.
type Card interface {
	PowerOn(ctx context.Context) error
	PowerOff(ctx context.Context) error
	Reset(ctx context.Context) error
	ATR(ctx context.Context) ([]byte, error)
	Transmit(ctx context.Context, apdu []byte) ([]byte, error)
}

// Waiter is an optional interface implemented by cards (such as physical PC/SC
// relays) that can wait until a card is present before dialing a peer.
type Waiter interface {
	WaitPresent(ctx context.Context) error
}

// ReadFrame reads a single length-prefixed VPCD frame from r.
// A zero-length frame returns an empty non-nil slice and nil error.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: truncated length header: %w", ErrProtocol, err)
		}
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		clear(buf)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: truncated payload (%d bytes): %w", ErrProtocol, n, err)
		}
		return nil, err
	}
	return buf, nil
}

// WriteFrame writes a single length-prefixed VPCD frame to w in a single write.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxPayload {
		return fmt.Errorf("%w: got %d bytes", ErrPayloadTooLarge, len(payload))
	}
	buf := make([]byte, 2+len(payload))
	defer clear(buf)
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:], payload)
	return writeFull(w, buf)
}

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

// ExpectsResponse reports whether a VPCD request frame expects a response frame
// from the virtual ICC. PowerOff (0x00), PowerOn (0x01), and Reset (0x02) send
// no response on the wire; GetATR (0x04) and APDUs (len > 1) always expect one.
func ExpectsResponse(req []byte) bool {
	if len(req) == 1 {
		switch req[0] {
		case CtrlPowerOff, CtrlPowerOn, CtrlReset:
			return false
		}
	}
	return true
}

// TransmitterCard wraps an APDU transmit function (such as an iso7816.Transmitter
// or pivtest.Card) as a [Card] with a fixed ATR and optional power/reset hooks.
func TransmitterCard(atr []byte, transmit func(context.Context, []byte) ([]byte, error), onReset ...func()) Card {
	var resets []func()
	for _, fn := range onReset {
		if fn != nil {
			resets = append(resets, fn)
		}
	}
	return &txCard{
		atr:      bytes.Clone(atr),
		transmit: transmit,
		resets:   resets,
	}
}

type txCard struct {
	mu       sync.Mutex
	atr      []byte
	transmit func(context.Context, []byte) ([]byte, error)
	resets   []func()
}

func (c *txCard) PowerOn(context.Context) error { return nil }

func (c *txCard) PowerOff(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, fn := range c.resets {
		fn()
	}
	return nil
}

func (c *txCard) Reset(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, fn := range c.resets {
		fn()
	}
	return nil
}

func (c *txCard) ATR(context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.atr) == 0 {
		return nil, ErrCardRemoved
	}
	return bytes.Clone(c.atr), nil
}

func (c *txCard) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if c.transmit == nil {
		return nil, fmt.Errorf("%w: nil transmit callback", ErrProtocol)
	}
	return c.transmit(ctx, apdu)
}
