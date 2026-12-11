package vpcd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"
)

const defaultIdleProbeInterval = 5 * time.Second

// BridgeConfig configures [RunBridge] to relay VPCD frames between a remote
// card relay (usually over TLS 1.3 mTLS) and a local plaintext ifd-vpcd daemon
// on loopback.
type BridgeConfig struct {
	// Exactly one of RemoteListen or RemoteDial must be set.
	RemoteListen string
	RemoteDial   string

	// Exactly one of LocalListen or LocalDial must be set.
	// LocalListen (e.g. "127.0.0.1:35963") opens only while an authenticated
	// remote relay is connected, matching ifd-vpcd reversed mode.
	// LocalDial dials an already-listening local ifd-vpcd socket.
	LocalListen string
	LocalDial   string

	// TLSConfig protects the remote side.
	TLSConfig *tls.Config

	// Dialer overrides outbound dialing when RemoteDial or LocalDial is set.
	Dialer *net.Dialer

	// IdleProbeInterval sets how often the bridge sends CtrlGetATR to the remote
	// relay while waiting for a local ifd-vpcd connection. Zero uses 5s; negative
	// disables idle probing.
	IdleProbeInterval time.Duration

	// IOTimeout bounds individual frame reads/writes and dials. Zero uses 30s.
	IOTimeout time.Duration

	Logger *slog.Logger
}

// RunBridge runs the remote-to-local VPCD bridge until ctx is canceled.
func RunBridge(ctx context.Context, cfg BridgeConfig) error {
	if (cfg.RemoteListen == "") == (cfg.RemoteDial == "") {
		return fmt.Errorf("%w: exactly one of RemoteListen or RemoteDial must be set", ErrProtocol)
	}
	if (cfg.LocalListen == "") == (cfg.LocalDial == "") {
		return fmt.Errorf("%w: exactly one of LocalListen or LocalDial must be set", ErrProtocol)
	}
	if cfg.IdleProbeInterval == 0 {
		cfg.IdleProbeInterval = defaultIdleProbeInterval
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 30 * time.Second
	}

	if cfg.RemoteListen != "" {
		return runBridgeRemoteListen(ctx, cfg)
	}
	return runBridgeRemoteDial(ctx, cfg)
}

func runBridgeRemoteListen(ctx context.Context, cfg BridgeConfig) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.RemoteListen)
	if err != nil {
		return err
	}
	if cfg.TLSConfig != nil {
		ln = tls.NewListener(ln, cfg.TLSConfig)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer func() {
		stopClose()
		_ = ln.Close()
	}()

	for {
		remoteConn, err := ln.Accept()
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return err
		}
		if tc, ok := remoteConn.(*tls.Conn); ok {
			hsCtx, cancel := context.WithTimeout(ctx, cfg.IOTimeout)
			err := tc.HandshakeContext(hsCtx)
			cancel()
			if err != nil {
				if cfg.Logger != nil {
					cfg.Logger.Warn("vpcd bridge TLS handshake failed",
						slog.String("remote", remoteConn.RemoteAddr().String()),
						slog.String("error", err.Error()))
				}
				_ = remoteConn.Close()
				continue
			}
		}

		setNoDelay(remoteConn)
		logBridgePeer(cfg.Logger, "vpcd bridge remote relay connected", remoteConn)
		err = runBridgeSession(ctx, remoteConn, cfg)
		_ = remoteConn.Close()
		if cfg.Logger != nil && ctx.Err() == nil {
			reason := "eof"
			if err != nil {
				reason = err.Error()
			}
			cfg.loggerReason("vpcd bridge remote relay disconnected", remoteConn, reason)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func runBridgeRemoteDial(ctx context.Context, cfg BridgeConfig) error {
	backoff := defaultInitialBackoff
	opts := options{
		tlsConfig: cfg.TLSConfig,
		dialer:    cfg.Dialer,
		ioTimeout: cfg.IOTimeout,
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remoteConn, err := dialPeer(ctx, cfg.RemoteDial, &opts)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if cfg.Logger != nil {
				cfg.Logger.Warn("vpcd bridge remote dial failed",
					slog.String("addr", cfg.RemoteDial),
					slog.String("error", err.Error()))
			}
			if err := sleepWithContext(ctx, backoff); err != nil {
				return err
			}
			backoff = min(backoff*2, defaultMaxBackoff)
			continue
		}
		setNoDelay(remoteConn)
		logBridgePeer(cfg.Logger, "vpcd bridge connected to remote relay", remoteConn)
		started := time.Now()
		err = runBridgeSession(ctx, remoteConn, cfg)
		_ = remoteConn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if cfg.Logger != nil {
			reason := "eof"
			if err != nil {
				reason = err.Error()
			}
			cfg.loggerReason("vpcd bridge disconnected from remote relay", remoteConn, reason)
		}
		if time.Since(started) >= backoff {
			backoff = defaultInitialBackoff
		}
		if err := sleepWithContext(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, defaultMaxBackoff)
	}
}

func runBridgeSession(ctx context.Context, remoteConn net.Conn, cfg BridgeConfig) error {
	relay := &bridgeRelay{
		conn:      remoteConn,
		ioTimeout: cfg.IOTimeout,
	}
	if cfg.LocalListen != "" {
		return runBridgeLocalListen(ctx, relay, cfg)
	}
	return runBridgeLocalDial(ctx, relay, cfg)
}

func runBridgeLocalListen(ctx context.Context, relay *bridgeRelay, cfg BridgeConfig) error {
	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	localLn, err := (&net.ListenConfig{}).Listen(sessCtx, "tcp", cfg.LocalListen)
	if err != nil {
		return err
	}
	stopClose := context.AfterFunc(sessCtx, func() {
		_ = localLn.Close()
		_ = relay.conn.SetDeadline(time.Now())
		_ = relay.conn.Close()
	})
	defer func() {
		stopClose()
		_ = localLn.Close()
	}()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := localLn.Accept()
			select {
			case acceptCh <- acceptResult{conn: c, err: err}:
				if err != nil {
					return
				}
			case <-sessCtx.Done():
				if c != nil {
					_ = c.Close()
				}
				return
			}
		}
	}()
	defer func() {
		cancelSess()
		_ = localLn.Close()
		<-acceptDone
	}()

	var probeC <-chan time.Time
	if cfg.IdleProbeInterval > 0 {
		ticker := time.NewTicker(cfg.IdleProbeInterval)
		defer ticker.Stop()
		probeC = ticker.C
	}

	for {
		select {
		case <-sessCtx.Done():
			return sessCtx.Err()
		case <-probeC:
			if err := relay.probeATR(sessCtx); err != nil {
				return err
			}
		case res := <-acceptCh:
			if res.err != nil {
				if sessCtx.Err() != nil {
					return sessCtx.Err()
				}
				return res.err
			}
			setNoDelay(res.conn)
			if cfg.Logger != nil {
				cfg.Logger.Debug("vpcd local peer connected", slog.String("local", res.conn.RemoteAddr().String()))
			}
			if err := forwardStream(sessCtx, res.conn, relay); err != nil {
				return err
			}
			if cfg.Logger != nil {
				cfg.Logger.Debug("vpcd local peer disconnected cleanly", slog.String("local", res.conn.RemoteAddr().String()))
			}
		}
	}
}

func runBridgeLocalDial(ctx context.Context, relay *bridgeRelay, cfg BridgeConfig) error {
	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	stopClose := context.AfterFunc(sessCtx, func() {
		_ = relay.conn.SetDeadline(time.Now())
		_ = relay.conn.Close()
	})
	defer stopClose()

	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: cfg.IOTimeout}
	}
	backoff := defaultInitialBackoff
	for {
		if err := sessCtx.Err(); err != nil {
			return err
		}
		localConn, err := d.DialContext(sessCtx, "tcp", cfg.LocalDial)
		if err != nil {
			if cfg.IdleProbeInterval > 0 {
				if probeErr := relay.probeATR(sessCtx); probeErr != nil {
					return probeErr
				}
			}
			if err := sleepWithContext(sessCtx, backoff); err != nil {
				return err
			}
			backoff = min(backoff*2, defaultMaxBackoff)
			continue
		}
		backoff = defaultInitialBackoff
		setNoDelay(localConn)
		if cfg.Logger != nil {
			cfg.Logger.Debug("vpcd bridge dialed local peer", slog.String("addr", cfg.LocalDial))
		}
		started := time.Now()
		err = forwardStream(sessCtx, localConn, relay)
		if err != nil {
			return err
		}
		if time.Since(started) < backoff {
			backoff = min(backoff*2, defaultMaxBackoff)
		}
		if err := sleepWithContext(sessCtx, backoff); err != nil {
			return err
		}
	}
}

func forwardStream(ctx context.Context, local net.Conn, relay *bridgeRelay) error {
	defer func() { _ = local.Close() }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = local.SetDeadline(time.Now())
		_ = local.Close()
	})
	defer stopCancel()

	for {
		req, err := readServerFrame(ctx, local, relay.ioTimeout)
		if err != nil {
			if errors.Is(err, io.EOF) && ctx.Err() == nil {
				return relay.sendPowerOff(ctx)
			}
			return err
		}
		if len(req) == 0 {
			return fmt.Errorf("%w: empty request from local peer", ErrProtocol)
		}

		resp, expectsResp, removed, err := relay.forward(ctx, req)
		clear(req)
		if err != nil {
			return err
		}
		if expectsResp {
			writeErr := writeServerFrame(ctx, local, resp, relay.ioTimeout)
			clear(resp)
			if writeErr != nil {
				return writeErr
			}
			if removed {
				return ErrCardRemoved
			}
		}
	}
}

type bridgeRelay struct {
	conn      net.Conn
	ioTimeout time.Duration
}

func (r *bridgeRelay) probeATR(ctx context.Context) error {
	resp, _, removed, err := r.forward(ctx, []byte{CtrlGetATR})
	clear(resp)
	if err != nil {
		return err
	}
	if removed {
		return ErrCardRemoved
	}
	return nil
}

func (r *bridgeRelay) sendPowerOff(ctx context.Context) error {
	offCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), powerOffTimeout)
	defer cancel()
	_, _, _, err := r.forward(offCtx, []byte{CtrlPowerOff})
	return err
}

func (r *bridgeRelay) forward(ctx context.Context, req []byte) (resp []byte, expectsResp, removed bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, false, false, err
	}
	if err := writeBridgeFrame(ctx, r.conn, req, r.ioTimeout); err != nil {
		return nil, false, false, err
	}
	if !ExpectsResponse(req) {
		return nil, false, false, nil
	}
	resp, err = readBridgeFrame(ctx, r.conn, r.ioTimeout)
	if err != nil {
		return nil, true, false, err
	}
	if len(resp) == 0 {
		return resp, true, true, nil
	}
	return resp, true, false, nil
}

func writeBridgeFrame(ctx context.Context, conn net.Conn, payload []byte, ioTimeout time.Duration) error {
	d := earliestDeadline(ctx, ioTimeout)
	if !d.IsZero() {
		if err := conn.SetWriteDeadline(d); err != nil && ctx.Err() == nil {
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

func readBridgeFrame(ctx context.Context, conn net.Conn, ioTimeout time.Duration) ([]byte, error) {
	d := earliestDeadline(ctx, ioTimeout)
	if !d.IsZero() {
		if err := conn.SetReadDeadline(d); err != nil && ctx.Err() == nil {
			return nil, err
		}
		defer func() {
			if ctx.Err() == nil {
				_ = conn.SetReadDeadline(time.Time{})
			}
		}()
	}
	return ReadFrame(conn)
}

func logBridgePeer(logger *slog.Logger, msg string, conn net.Conn) {
	if logger == nil {
		return
	}
	subj, fp, isTLS := PeerSummary(conn)
	attrs := []any{slog.String("remote", conn.RemoteAddr().String())}
	if isTLS {
		attrs = append(attrs, slog.String("peer_subject", subj), slog.String("peer_fingerprint", fp))
	}
	logger.Info(msg, attrs...)
}

func (c BridgeConfig) loggerReason(msg string, conn net.Conn, reason string) {
	if c.Logger == nil {
		return
	}
	c.Logger.Info(msg, slog.String("remote", conn.RemoteAddr().String()), slog.String("reason", reason))
}
