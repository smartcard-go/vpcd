// Package pcscrelay adapts a local PC/SC smartcard reader ([pcsc.Reader]) to a
// [vpcd.Card] and [vpcd.Waiter] so a physical smart card can be shared securely
// over a VPCD link.
package pcscrelay

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/vpcd"
)

const defaultExchangeTimeout = 30 * time.Second

// Option configures a [Card] created by [New].
type Option func(*options)

type options struct {
	share            pcsc.ShareMode
	protocols        pcsc.Protocols
	closeDisposition pcsc.Disposition
	exchangeTimeout  time.Duration
	logger           *slog.Logger
}

func defaultOptions() options {
	return options{
		share:            pcsc.Exclusive,
		protocols:        pcsc.AnyProtocol,
		closeDisposition: pcsc.Unpower,
		exchangeTimeout:  defaultExchangeTimeout,
	}
}

// WithShareMode sets the PC/SC share mode used when powering on the card
// (default [pcsc.Exclusive]).
func WithShareMode(m pcsc.ShareMode) Option {
	return func(o *options) { o.share = m }
}

// WithProtocols sets the PC/SC card protocols accepted on connect
// (default [pcsc.AnyProtocol]).
func WithProtocols(p pcsc.Protocols) Option {
	return func(o *options) { o.protocols = p }
}

// WithCloseDisposition sets what happens to the physical card on [Card.PowerOff]
// and [Card.Close] (default [pcsc.Unpower], clearing verified PIN state).
func WithCloseDisposition(d pcsc.Disposition) Option {
	return func(o *options) { o.closeDisposition = d }
}

// WithExchangeTimeout bounds individual PC/SC exchanges (default 30s).
func WithExchangeTimeout(d time.Duration) Option {
	return func(o *options) { o.exchangeTimeout = d }
}

// WithLogger sets an optional logger passed to PC/SC connections.
func WithLogger(l *slog.Logger) Option {
	return func(o *options) { o.logger = l }
}

// Card exposes a physical PC/SC reader as a [vpcd.Card] and [vpcd.Waiter].
// It is safe for concurrent use.
type Card struct {
	reader pcsc.Reader
	cfg    options

	mu           sync.Mutex
	conn         *pcsc.Conn
	powered      bool
	atr          []byte
	watching     bool
	watchSynced  bool
	watchPresent bool
	watchATR     []byte
	presentCh    chan struct{}

	watchMu     sync.Mutex
	watchCancel context.CancelFunc
	watchDone   chan struct{}
}

var (
	_ vpcd.Card   = (*Card)(nil)
	_ vpcd.Waiter = (*Card)(nil)
)

// New returns a [Card] backed by reader.
func New(reader pcsc.Reader, opts ...Option) *Card {
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Card{
		reader:    reader,
		cfg:       cfg,
		presentCh: make(chan struct{}),
	}
}

// Reader returns the configured PC/SC reader name.
func (c *Card) Reader() pcsc.Reader { return c.reader }

// StartWatch starts a background [pcsc.Watch] monitor for the reader. While
// active, card removal tears down any open PC/SC connection immediately and
// unpowered ATR queries are served from cached watch state without reconnecting.
// Call the returned stop function (or cancel ctx) to stop the watcher and wait
// for it to exit.
func (c *Card) StartWatch(ctx context.Context) func() {
	c.watchMu.Lock()
	if c.watchCancel != nil {
		cancelOld := c.watchCancel
		doneOld := c.watchDone
		c.watchCancel = nil
		c.watchDone = nil
		c.watchMu.Unlock()
		cancelOld()
		<-doneOld
		c.watchMu.Lock()
	}

	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.watchCancel = cancel
	c.watchDone = done

	c.mu.Lock()
	c.watching = true
	c.watchSynced = false
	c.mu.Unlock()
	c.watchMu.Unlock()

	go func() {
		defer close(done)
		for ev, err := range pcsc.Watch(watchCtx) {
			if err != nil {
				if watchCtx.Err() != nil {
					return
				}
				continue
			}
			if ev.Reader != c.reader {
				continue
			}
			var staleConn *pcsc.Conn
			c.mu.Lock()
			c.watchSynced = true
			if ev.Present() {
				c.watchPresent = true
				c.watchATR = ev.ATR.Bytes()
			} else {
				c.watchPresent = false
				c.watchATR = nil
				if c.conn != nil {
					staleConn = c.conn
					c.conn = nil
					c.powered = false
					c.atr = nil
				}
			}
			c.notifyWatchLocked()
			c.mu.Unlock()
			if staleConn != nil {
				_ = staleConn.Close()
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
			c.watchMu.Lock()
			if c.watchDone == done {
				c.watchCancel = nil
				c.watchDone = nil
			}
			c.watchMu.Unlock()

			c.mu.Lock()
			c.watching = false
			c.watchSynced = false
			c.watchPresent = false
			c.watchATR = nil
			c.notifyWatchLocked()
			c.mu.Unlock()
		})
	}
}

func (c *Card) notifyWatchLocked() {
	close(c.presentCh)
	c.presentCh = make(chan struct{})
}

// WaitPresent blocks until a responsive card is present in the reader or ctx ends.
func (c *Card) WaitPresent(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		watching := c.watching
		present := c.watchPresent
		ch := c.presentCh
		c.mu.Unlock()

		if watching {
			if present {
				return nil
			}
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		// One-shot fallback when StartWatch is not active.
		wCtx, cancel := context.WithCancel(ctx)
		for ev, err := range pcsc.Watch(wCtx) {
			if err != nil {
				cancel()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return mapPCSCError(err)
			}
			if ev.Reader == c.reader && ev.Present() {
				cancel()
				return nil
			}
		}
		cancel()
		return cmp.Or(ctx.Err(), vpcd.ErrCardRemoved)
	}
}

// PowerOn connects to the physical card (or verifies an active connection) and
// caches its ATR.
func (c *Card) PowerOn(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.powerOnLocked(ctx)
}

func (c *Card) powerOnLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.conn != nil {
		st, err := c.conn.Do(ctx, func(tx *pcsc.Tx) (pcsc.Status, error) {
			return tx.Status()
		})
		if err == nil {
			c.atr = st.ATR.Bytes()
			c.powered = true
			return nil
		}
		_ = c.conn.Close()
		c.conn = nil
		c.powered = false
		c.atr = nil
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	conn, err := c.connect(ctx, c.cfg.share, c.cfg.closeDisposition)
	if err != nil {
		return mapPCSCError(err)
	}
	st, err := conn.Do(ctx, func(tx *pcsc.Tx) (pcsc.Status, error) {
		return tx.Status()
	})
	if err != nil {
		_ = conn.Close()
		return mapPCSCError(err)
	}
	c.conn = conn
	c.powered = true
	c.atr = st.ATR.Bytes()
	return nil
}

// PowerOff disconnects the physical card using the configured close disposition
// (default [pcsc.Unpower]) so card security state is cleared.
func (c *Card) PowerOff(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.powered = false
	c.atr = nil
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	return mapPCSCError(conn.Close())
}

// Reset resets the physical card and refreshes its cached ATR.
func (c *Card) Reset(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return c.powerOnLocked(ctx)
	}
	if _, err := c.conn.Do(ctx, func(*pcsc.Tx) (struct{}, error) {
		return struct{}{}, nil
	}, pcsc.EndWith(pcsc.Reset)); err != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.powered = false
		c.atr = nil
		return mapPCSCError(err)
	}
	st, err := c.conn.Do(ctx, func(tx *pcsc.Tx) (pcsc.Status, error) {
		return tx.Status()
	})
	if err != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.powered = false
		c.atr = nil
		return mapPCSCError(err)
	}
	c.atr = st.ATR.Bytes()
	c.powered = true
	return nil
}

// ATR returns the card's ATR, or [vpcd.ErrCardRemoved] if no card is present.
func (c *Card) ATR(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.powered && c.conn != nil {
		st, err := c.conn.Do(ctx, func(tx *pcsc.Tx) (pcsc.Status, error) {
			return tx.Status()
		})
		if err != nil {
			_ = c.conn.Close()
			c.conn = nil
			c.powered = false
			c.atr = nil
			c.mu.Unlock()
			return nil, mapPCSCError(err)
		}
		atr := st.ATR.Bytes()
		c.atr = bytes.Clone(atr)
		c.mu.Unlock()
		if len(atr) == 0 {
			return nil, vpcd.ErrCardRemoved
		}
		return atr, nil
	}

	if c.watching && c.watchSynced {
		present := c.watchPresent
		atr := bytes.Clone(c.watchATR)
		c.mu.Unlock()
		if !present || len(atr) == 0 {
			return nil, vpcd.ErrCardRemoved
		}
		return atr, nil
	}
	c.mu.Unlock()

	probeConn, err := c.connect(ctx, pcsc.Shared, pcsc.Leave)
	if err != nil {
		return nil, mapPCSCError(err)
	}
	st, err := probeConn.Do(ctx, func(tx *pcsc.Tx) (pcsc.Status, error) {
		return tx.Status()
	})
	_ = probeConn.Close()
	if err != nil {
		return nil, mapPCSCError(err)
	}
	atr := st.ATR.Bytes()
	if len(atr) == 0 {
		return nil, vpcd.ErrCardRemoved
	}
	return atr, nil
}

// Transmit sends apdu to the physical card, lazily powering on if needed.
func (c *Card) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		if err := c.powerOnLocked(ctx); err != nil {
			return nil, err
		}
	}
	resp, err := c.conn.Do(ctx, func(tx *pcsc.Tx) ([]byte, error) {
		return tx.Transmit(ctx, apdu)
	})
	if err != nil {
		mapped := mapPCSCError(err)
		if errors.Is(mapped, vpcd.ErrCardRemoved) {
			_ = c.conn.Close()
			c.conn = nil
			c.powered = false
			c.atr = nil
		}
		return nil, mapped
	}
	return resp, nil
}

// Close stops any active watcher and closes any open PC/SC connection.
func (c *Card) Close() error {
	c.watchMu.Lock()
	cancel := c.watchCancel
	done := c.watchDone
	c.watchCancel = nil
	c.watchDone = nil
	c.watchMu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}

	c.mu.Lock()
	c.watching = false
	c.watchSynced = false
	c.watchPresent = false
	c.watchATR = nil
	conn := c.conn
	c.conn = nil
	c.powered = false
	c.atr = nil
	c.notifyWatchLocked()
	c.mu.Unlock()

	if conn == nil {
		return nil
	}
	return mapPCSCError(conn.Close())
}

func (c *Card) connect(ctx context.Context, share pcsc.ShareMode, closeDisp pcsc.Disposition) (*pcsc.Conn, error) {
	opts := []pcsc.Option{
		pcsc.WithShareMode(share),
		pcsc.WithProtocols(c.cfg.protocols),
		pcsc.WithCloseDisposition(closeDisp),
		pcsc.WithExchangeTimeout(c.cfg.exchangeTimeout),
	}
	if c.cfg.logger != nil {
		opts = append(opts, pcsc.WithLogger(c.cfg.logger))
	}
	return c.reader.Connect(ctx, opts...)
}

func mapPCSCError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pcsc.ErrNoSmartcard) ||
		errors.Is(err, pcsc.ErrRemovedCard) ||
		errors.Is(err, pcsc.ErrUnresponsiveCard) ||
		errors.Is(err, pcsc.ErrUnpoweredCard) ||
		errors.Is(err, pcsc.ErrUnknownReader) ||
		errors.Is(err, pcsc.ErrReaderUnavailable) ||
		errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return fmt.Errorf("%w: %w", vpcd.ErrCardRemoved, err)
	}
	return err
}
