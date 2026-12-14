package vpcd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

const (
	defaultInitialBackoff   = 250 * time.Millisecond
	defaultMaxBackoff       = 5 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
	powerOffTimeout         = 5 * time.Second
)

// Option configures [ServeConn], [DialAndServe], [ListenAndServe],
// [ServeListener], and [NewClient].
type Option func(*options)

type options struct {
	logger               *slog.Logger
	tlsConfig            *tls.Config
	dialer               *net.Dialer
	initialBackoff       time.Duration
	maxBackoff           time.Duration
	powerOffOnDisconnect bool
	ioTimeout            time.Duration
}

func defaultOptions() options {
	return options{
		initialBackoff:       defaultInitialBackoff,
		maxBackoff:           defaultMaxBackoff,
		powerOffOnDisconnect: true,
	}
}

// WithLogger sets an optional structured logger for connection and control events.
func WithLogger(l *slog.Logger) Option {
	return func(o *options) { o.logger = l }
}

// WithTLSConfig configures TLS 1.3 on dialed or accepted connections.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(o *options) { o.tlsConfig = cfg }
}

// WithDialer sets a custom *net.Dialer for [DialAndServe].
func WithDialer(d *net.Dialer) Option {
	return func(o *options) { o.dialer = d }
}

// WithReconnectBackoff sets the exponential reconnect delay bounds for [DialAndServe].
func WithReconnectBackoff(initial, max time.Duration) Option {
	return func(o *options) {
		if initial > 0 {
			o.initialBackoff = initial
		}
		if max > 0 {
			o.maxBackoff = max
		}
		if o.maxBackoff < o.initialBackoff {
			o.maxBackoff = o.initialBackoff
		}
	}
}

// WithPowerOffOnDisconnect controls whether [ServeConn] invokes card.PowerOff
// whenever the connection ends. Default is true so verified card PIN state is
// cleared automatically.
func WithPowerOffOnDisconnect(enabled bool) Option {
	return func(o *options) { o.powerOffOnDisconnect = enabled }
}

// WithIOTimeout bounds write operations and payload reads after a frame header
// arrives, as well as dial and TLS handshake durations.
func WithIOTimeout(d time.Duration) Option {
	return func(o *options) { o.ioTimeout = d }
}

// ServeConn serves VPCD requests from conn to card until EOF, card removal,
// protocol error, or cancellation of ctx.
func ServeConn(ctx context.Context, conn net.Conn, card Card, opts ...Option) error {
	if conn == nil {
		return fmt.Errorf("%w: nil connection", ErrProtocol)
	}
	if card == nil {
		return fmt.Errorf("%w: nil card", ErrProtocol)
	}
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	setNoDelay(conn)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stopCancel()

	if cfg.powerOffOnDisconnect {
		defer func() {
			offCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), powerOffTimeout)
			defer cancel()
			if err := card.PowerOff(offCtx); err != nil && cfg.logger != nil {
				cfg.logger.Debug("vpcd power off on disconnect failed", slog.String("error", err.Error()))
			}
		}()
	}

	for {
		req, err := readServerFrame(ctx, conn, cfg.ioTimeout)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return nil
			}
			return err
		}
		if len(req) == 0 {
			return fmt.Errorf("%w: empty request frame", ErrProtocol)
		}

		if len(req) == 1 {
			ctrl := req[0]
			switch ctrl {
			case CtrlPowerOff:
				if err := card.PowerOff(ctx); err != nil {
					if errors.Is(err, ErrCardRemoved) {
						return err
					}
					return err
				}
			case CtrlPowerOn:
				if err := card.PowerOn(ctx); err != nil {
					return err
				}
			case CtrlReset:
				if err := card.Reset(ctx); err != nil {
					return err
				}
			case CtrlGetATR:
				atr, err := card.ATR(ctx)
				if errors.Is(err, ErrCardRemoved) || (err == nil && len(atr) == 0) {
					_ = writeServerFrame(ctx, conn, nil, cfg.ioTimeout)
					return ErrCardRemoved
				}
				if err != nil {
					return err
				}
				err = writeServerFrame(ctx, conn, atr, cfg.ioTimeout)
				clear(atr)
				if err != nil {
					return err
				}
			default:
				return fmt.Errorf("%w: 0x%02X", ErrUnknownControl, ctrl)
			}
			continue
		}

		resp, err := card.Transmit(ctx, req)
		clear(req)
		if errors.Is(err, ErrCardRemoved) {
			_ = writeServerFrame(ctx, conn, nil, cfg.ioTimeout)
			return err
		}
		if err != nil {
			return err
		}
		err = writeServerFrame(ctx, conn, resp, cfg.ioTimeout)
		clear(resp)
		if err != nil {
			return err
		}
	}
}

// DialAndServe connects to addr (with TLS if [WithTLSConfig] is set) and serves
// card until ctx is canceled. If card implements [Waiter], DialAndServe waits
// for a card to become present before opening or reopening the connection.
func DialAndServe(ctx context.Context, addr string, card Card, opts ...Option) error {
	if addr == "" {
		return fmt.Errorf("%w: empty dial address", ErrProtocol)
	}
	if card == nil {
		return fmt.Errorf("%w: nil card", ErrProtocol)
	}
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	backoff := cfg.initialBackoff
	waiter, hasWaiter := card.(Waiter)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hasWaiter {
			if err := waiter.WaitPresent(ctx); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				if cfg.logger != nil {
					cfg.logger.Warn("vpcd wait for card failed", slog.String("error", err.Error()))
				}
				if err := sleepWithContext(ctx, backoff); err != nil {
					return err
				}
				backoff = min(backoff*2, cfg.maxBackoff)
				continue
			}
		}

		conn, err := dialPeer(ctx, addr, &cfg)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if cfg.logger != nil {
				cfg.logger.Warn("vpcd dial failed", slog.String("addr", addr), slog.String("error", err.Error()))
			}
			if err := sleepWithContext(ctx, backoff); err != nil {
				return err
			}
			backoff = min(backoff*2, cfg.maxBackoff)
			continue
		}

		if cfg.logger != nil {
			subj, fp, isTLS := PeerSummary(conn)
			attrs := []any{slog.String("addr", addr), slog.String("remote", conn.RemoteAddr().String())}
			if isTLS {
				attrs = append(attrs, slog.String("peer_subject", subj), slog.String("peer_fingerprint", fp))
			}
			cfg.logger.Info("vpcd relay connected", attrs...)
		}

		started := time.Now()
		err = ServeConn(ctx, conn, card, opts...)
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil && cfg.logger != nil {
			cfg.logger.Info("vpcd relay disconnected", slog.String("addr", addr), slog.String("reason", err.Error()))
		} else if cfg.logger != nil {
			cfg.logger.Info("vpcd relay disconnected", slog.String("addr", addr), slog.String("reason", "eof"))
		}

		if time.Since(started) >= backoff {
			backoff = cfg.initialBackoff
		}
		if err := sleepWithContext(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, cfg.maxBackoff)
	}
}

// ListenAndServe listens on addr and serves incoming VPCD peers for card until
// ctx is canceled.
func ListenAndServe(ctx context.Context, addr string, card Card, opts ...Option) error {
	if addr == "" {
		return fmt.Errorf("%w: empty listen address", ErrProtocol)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return ServeListener(ctx, ln, card, opts...)
}

// ServeListener accepts connections from ln and serves card one peer at a time
// until ctx is canceled. Concurrent extra connections are rejected immediately.
func ServeListener(ctx context.Context, ln net.Listener, card Card, opts ...Option) error {
	if ln == nil {
		return fmt.Errorf("%w: nil listener", ErrProtocol)
	}
	if card == nil {
		return fmt.Errorf("%w: nil card", ErrProtocol)
	}
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if cfg.tlsConfig != nil {
		ln = tls.NewListener(ln, cfg.tlsConfig)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer func() {
		stopClose()
		_ = ln.Close()
	}()

	var active atomic.Bool
	var currentDone chan struct{}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				if currentDone != nil {
					<-currentDone
				}
				return ctxErr
			}
			return err
		}

		if active.Load() {
			if cfg.logger != nil {
				cfg.logger.Warn("vpcd rejected concurrent connection; peer already active",
					slog.String("remote", conn.RemoteAddr().String()))
			}
			_ = conn.Close()
			continue
		}

		if tc, ok := conn.(*tls.Conn); ok {
			hsTimeout := cfg.ioTimeout
			if hsTimeout <= 0 {
				hsTimeout = defaultHandshakeTimeout
			}
			hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
			err := tc.HandshakeContext(hsCtx)
			cancel()
			if err != nil {
				if cfg.logger != nil {
					cfg.logger.Warn("vpcd TLS handshake failed", slog.String("remote", conn.RemoteAddr().String()), slog.String("error", err.Error()))
				}
				_ = conn.Close()
				continue
			}
		}

		active.Store(true)
		peerDone := make(chan struct{})
		currentDone = peerDone
		go func(c net.Conn, done chan struct{}) {
			defer func() {
				_ = c.Close()
				active.Store(false)
				close(done)
			}()
			if cfg.logger != nil {
				subj, fp, isTLS := PeerSummary(c)
				attrs := []any{slog.String("remote", c.RemoteAddr().String())}
				if isTLS {
					attrs = append(attrs, slog.String("peer_subject", subj), slog.String("peer_fingerprint", fp))
				}
				cfg.logger.Info("vpcd peer connected", attrs...)
			}
			err := ServeConn(ctx, c, card, opts...)
			if cfg.logger != nil && ctx.Err() == nil {
				reason := "eof"
				if err != nil {
					reason = err.Error()
				}
				cfg.logger.Info("vpcd peer disconnected", slog.String("remote", c.RemoteAddr().String()), slog.String("reason", reason))
			}
		}(conn, peerDone)
	}
}

func dialPeer(ctx context.Context, addr string, cfg *options) (net.Conn, error) {
	d := cfg.dialer
	if d == nil {
		timeout := cfg.ioTimeout
		if timeout <= 0 {
			timeout = defaultHandshakeTimeout
		}
		d = &net.Dialer{Timeout: timeout}
	}
	if cfg.tlsConfig != nil {
		td := &tls.Dialer{NetDialer: d, Config: cfg.tlsConfig.Clone()}
		return td.DialContext(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, "tcp", addr)
}

func readServerFrame(ctx context.Context, conn net.Conn, ioTimeout time.Duration) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Do not bound idle time waiting for the first byte of the next request.
	if err := conn.SetReadDeadline(time.Time{}); err != nil && ctx.Err() == nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: truncated length header: %w", ErrProtocol, err)
		}
		return nil, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n == 0 {
		return []byte{}, nil
	}
	if ioTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(ioTimeout)); err != nil && ctx.Err() == nil {
			return nil, err
		}
		defer func() {
			if ctx.Err() == nil {
				_ = conn.SetReadDeadline(time.Time{})
			}
		}()
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		clear(buf)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: truncated payload (%d bytes): %w", ErrProtocol, n, err)
		}
		return nil, err
	}
	return buf, nil
}

func writeServerFrame(ctx context.Context, conn net.Conn, payload []byte, ioTimeout time.Duration) error {
	if ioTimeout > 0 {
		if err := conn.SetWriteDeadline(time.Now().Add(ioTimeout)); err != nil && ctx.Err() == nil {
			return err
		}
		defer func() {
			if ctx.Err() == nil {
				_ = conn.SetWriteDeadline(time.Time{})
			}
		}()
	}
	return WriteFrame(conn, payload)
}

func setNoDelay(conn net.Conn) {
	for conn != nil {
		if nd, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
			_ = nd.SetNoDelay(true)
			return
		}
		unwrapper, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return
		}
		conn = unwrapper.NetConn()
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
