package vpcd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Client speaks the initiator (ifd-vpcd) side of the VPCD wire protocol over a
// single stream connection. It is safe for concurrent use; operations are
// serialized over the underlying connection.
type Client struct {
	conn      net.Conn
	mu        sync.Mutex
	ioTimeout time.Duration
	broken    bool
}

// NewClient wraps conn as a VPCD initiator client.
func NewClient(conn net.Conn, opts ...Option) *Client {
	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	setNoDelay(conn)
	return &Client{
		conn:      conn,
		ioTimeout: cfg.ioTimeout,
	}
}

// Close closes the underlying connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// PowerOff instructs the virtual ICC to power off. No response is expected.
func (c *Client) PowerOff(ctx context.Context) error {
	return c.sendControl(ctx, CtrlPowerOff)
}

// PowerOn instructs the virtual ICC to power on. No response is expected.
func (c *Client) PowerOn(ctx context.Context) error {
	return c.sendControl(ctx, CtrlPowerOn)
}

// Reset instructs the virtual ICC to reset. No response is expected.
func (c *Client) Reset(ctx context.Context) error {
	return c.sendControl(ctx, CtrlReset)
}

// ATR requests the Answer To Reset from the virtual ICC.
// Returns [ErrCardRemoved] if the virtual ICC responds with an empty frame.
func (c *Client) ATR(ctx context.Context) ([]byte, error) {
	resp, err := c.exchange(ctx, []byte{CtrlGetATR})
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, ErrCardRemoved
	}
	return resp, nil
}

// Transmit sends a command APDU and returns the card's response APDU.
// Returns [ErrCardRemoved] if the virtual ICC responds with an empty frame.
func (c *Client) Transmit(ctx context.Context, apdu []byte) ([]byte, error) {
	if len(apdu) == 0 {
		return nil, fmt.Errorf("%w: empty APDU", ErrProtocol)
	}
	if len(apdu) > MaxPayload {
		return nil, fmt.Errorf("%w: APDU length %d", ErrPayloadTooLarge, len(apdu))
	}
	resp, err := c.exchange(ctx, apdu)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, ErrCardRemoved
	}
	return resp, nil
}

func (c *Client) sendControl(ctx context.Context, ctrl byte) error {
	if c == nil || c.conn == nil {
		return fmt.Errorf("%w: nil connection", ErrProtocol)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return fmt.Errorf("%w: connection aborted", ErrProtocol)
	}
	if err := c.writeLocked(ctx, []byte{ctrl}); err != nil {
		c.broken = true
		return err
	}
	return nil
}

func (c *Client) exchange(ctx context.Context, req []byte) ([]byte, error) {
	if c == nil || c.conn == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrProtocol)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return nil, fmt.Errorf("%w: connection aborted", ErrProtocol)
	}

	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = c.conn.SetDeadline(time.Now())
		})
	}
	defer func() {
		if stop != nil {
			stop()
		}
		if ctx.Err() == nil && !c.broken {
			_ = c.conn.SetDeadline(time.Time{})
		}
	}()

	if err := c.setWriteDeadlineLocked(ctx); err != nil {
		c.broken = true
		return nil, err
	}
	if err := WriteFrame(c.conn, req); err != nil {
		c.broken = true
		return nil, c.ctxOrErr(ctx, err)
	}
	if err := c.setReadDeadlineLocked(ctx); err != nil {
		c.broken = true
		return nil, err
	}
	resp, err := ReadFrame(c.conn)
	if err != nil {
		c.broken = true
		return nil, c.ctxOrErr(ctx, err)
	}
	return resp, nil
}

func (c *Client) writeLocked(ctx context.Context, frame []byte) error {
	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = c.conn.SetWriteDeadline(time.Now())
		})
	}
	defer func() {
		if stop != nil {
			stop()
		}
		if ctx.Err() == nil {
			_ = c.conn.SetWriteDeadline(time.Time{})
		}
	}()

	if err := c.setWriteDeadlineLocked(ctx); err != nil {
		return err
	}
	if err := WriteFrame(c.conn, frame); err != nil {
		return c.ctxOrErr(ctx, err)
	}
	return nil
}

func (c *Client) setWriteDeadlineLocked(ctx context.Context) error {
	d := earliestDeadline(ctx, c.ioTimeout)
	return c.conn.SetWriteDeadline(d)
}

func (c *Client) setReadDeadlineLocked(ctx context.Context) error {
	d := earliestDeadline(ctx, c.ioTimeout)
	return c.conn.SetReadDeadline(d)
}

func (c *Client) ctxOrErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	return err
}

func earliestDeadline(ctx context.Context, timeout time.Duration) time.Time {
	var d time.Time
	if timeout > 0 {
		d = time.Now().Add(timeout)
	}
	if cd, ok := ctx.Deadline(); ok && (d.IsZero() || cd.Before(d)) {
		d = cd
	}
	return d
}
