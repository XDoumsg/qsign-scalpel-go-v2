package exchange

import (
	"context"
	"net"
	"time"
)

type PacketHandlerOptions struct {
	Addr       string
	Dialer     func(ctx context.Context, network string, address string) (net.Conn, error)
	Sequence   int32
	Reserve    ReserveBuilder
	AppID      int32
	AndroidID  string
	WriteLimit time.Duration
}

type PacketHandler struct {
	client *Client
}

func NewPacketHandler(opts PacketHandlerOptions) *PacketHandler {
	return &PacketHandler{
		client: NewClient(ClientOptions{
			Addr:       opts.Addr,
			Dialer:     opts.Dialer,
			Sequence:   opts.Sequence,
			Reserve:    opts.Reserve,
			AppID:      opts.AppID,
			AndroidID:  opts.AndroidID,
			WriteLimit: opts.WriteLimit,
		}),
	}
}

func NewPacketHandlerFromClient(client *Client) *PacketHandler {
	return &PacketHandler{client: client}
}

func (h *PacketHandler) Connect(ctx context.Context) error {
	if h == nil || h.client == nil {
		return ErrClientClosed
	}
	return h.client.Connect(ctx)
}

func (h *PacketHandler) Disconnect() error {
	if h == nil || h.client == nil {
		return ErrClientClosed
	}
	return h.client.Disconnect()
}

func (h *PacketHandler) SendPacket(ctx context.Context, command string, payload []byte) (SSOResponse, error) {
	if h == nil || h.client == nil {
		return SSOResponse{}, ErrClientClosed
	}
	return h.client.Send(ctx, command, payload)
}

func (h *PacketHandler) Client() *Client {
	if h == nil {
		return nil
	}
	return h.client
}
