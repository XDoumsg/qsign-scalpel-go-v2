package exchange

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"time"
)

const (
	DefaultHost = "msfwifi.3g.qq.com"
	DefaultPort = "8080"
)

var ErrClientClosed = errors.New("exchange client closed")

type ReserveBuilder func(ctx context.Context, command string, payload []byte, sequence int32) ([]byte, error)

type ClientOptions struct {
	Addr       string
	Dialer     func(ctx context.Context, network string, address string) (net.Conn, error)
	Sequence   int32
	Reserve    ReserveBuilder
	AppID      int32
	AndroidID  string
	WriteLimit time.Duration
}

type Client struct {
	addr       string
	dialer     func(ctx context.Context, network string, address string) (net.Conn, error)
	reserve    ReserveBuilder
	appID      int32
	androidID  string
	writeLimit time.Duration

	mu        sync.Mutex
	conn      net.Conn
	connected bool
	closed    bool
	sequence  int32
	pending   map[int32]chan result
	done      chan struct{}
}

type result struct {
	resp SSOResponse
	err  error
}

func NewClient(opts ClientOptions) *Client {
	addr := opts.Addr
	if addr == "" {
		addr = net.JoinHostPort(DefaultHost, DefaultPort)
	}
	dialer := opts.Dialer
	if dialer == nil {
		var d net.Dialer
		dialer = d.DialContext
	}
	sequence := opts.Sequence
	if sequence == 0 {
		sequence = int32(rand.New(rand.NewSource(time.Now().UnixNano())).Intn(0x10000) + 0x10000)
	}
	return &Client{
		addr:       addr,
		dialer:     dialer,
		reserve:    opts.Reserve,
		appID:      opts.AppID,
		androidID:  opts.AndroidID,
		writeLimit: opts.WriteLimit,
		sequence:   sequence,
		pending:    make(map[int32]chan result),
		done:       make(chan struct{}),
	}
}

func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	c.mu.Unlock()

	conn, err := c.dialer(ctx, "tcp", c.addr)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		_ = conn.Close()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return ErrClientClosed
	}
	c.conn = conn
	c.connected = true
	c.done = make(chan struct{})
	c.mu.Unlock()

	go c.receiveLoop(conn)
	return nil
}

func (c *Client) Disconnect() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.conn = nil
	c.connected = false
	done := c.done
	pending := c.pending
	c.pending = make(map[int32]chan result)
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	select {
	case <-done:
	default:
		close(done)
	}
	for _, ch := range pending {
		ch <- result{err: ErrClientClosed}
		close(ch)
	}
	return nil
}

func (c *Client) Send(ctx context.Context, command string, payload []byte) (SSOResponse, error) {
	if err := c.Connect(ctx); err != nil {
		return SSOResponse{}, err
	}
	seq := c.nextSequence()
	reserve, err := c.buildReserve(ctx, command, payload, seq)
	if err != nil {
		return SSOResponse{}, err
	}
	sso, err := BuildSSO(SSORequest{
		Command:   command,
		Payload:   payload,
		Sequence:  seq,
		AppID:     c.appID,
		AndroidID: c.androidID,
		Reserve:   reserve,
	})
	if err != nil {
		return SSOResponse{}, err
	}
	frame, err := BuildEncryptedServiceFrame(sso)
	if err != nil {
		return SSOResponse{}, err
	}

	ch := make(chan result, 1)
	c.mu.Lock()
	if c.closed || !c.connected || c.conn == nil {
		c.mu.Unlock()
		return SSOResponse{}, ErrClientClosed
	}
	c.pending[seq] = ch
	conn := c.conn
	c.mu.Unlock()

	if c.writeLimit > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(c.writeLimit))
	}
	if _, err := conn.Write(frame); err != nil {
		c.removePending(seq)
		return SSOResponse{}, err
	}

	select {
	case result := <-ch:
		return result.resp, result.err
	case <-ctx.Done():
		c.removePending(seq)
		return SSOResponse{}, ctx.Err()
	}
}

func (c *Client) nextSequence() int32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	seq := c.sequence
	c.sequence++
	return seq
}

func (c *Client) buildReserve(ctx context.Context, command string, payload []byte, sequence int32) ([]byte, error) {
	if c.reserve == nil {
		return nil, nil
	}
	return c.reserve(ctx, command, payload, sequence)
}

func (c *Client) receiveLoop(conn net.Conn) {
	var loopErr error
	defer func() {
		if loopErr != nil && !errors.Is(loopErr, io.EOF) {
			c.failAll(loopErr)
		}
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.connected = false
		}
		done := c.done
		c.mu.Unlock()
		select {
		case <-done:
		default:
			close(done)
		}
	}()

	for {
		frame, err := readFrame(conn)
		if err != nil {
			loopErr = err
			return
		}
		service, err := ParseEncryptedServicePayload(frame)
		if err != nil {
			loopErr = err
			return
		}
		resp, err := ParseSSO(service)
		if err != nil {
			loopErr = err
			return
		}
		c.complete(resp.Sequence, result{resp: resp})
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(head[:]))
	if length < 4 {
		return nil, fmt.Errorf("invalid frame length: %d", length)
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (c *Client) complete(sequence int32, res result) {
	c.mu.Lock()
	ch, ok := c.pending[sequence]
	if ok {
		delete(c.pending, sequence)
	}
	c.mu.Unlock()
	if ok {
		ch <- res
		close(ch)
	}
}

func (c *Client) removePending(sequence int32) {
	c.mu.Lock()
	ch, ok := c.pending[sequence]
	if ok {
		delete(c.pending, sequence)
	}
	c.mu.Unlock()
	if ok {
		close(ch)
	}
}

func (c *Client) failAll(err error) {
	c.mu.Lock()
	pending := c.pending
	c.pending = make(map[int32]chan result)
	c.mu.Unlock()
	for _, ch := range pending {
		ch <- result{err: err}
		close(ch)
	}
}
