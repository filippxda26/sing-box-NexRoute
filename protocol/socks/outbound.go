package socks

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"github.com/sagernet/sing/service"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SOCKSOutboundOptions](registry, C.TypeSOCKS, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

type dnsLookupRouter interface {
	Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error)
}

type Outbound struct {
	outbound.Adapter
	dnsRouter      dnsLookupRouter
	logger         logger.ContextLogger
	client         *socks.Client
	resolve        bool
	socks5Fallback bool
	uotClient      *uot.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
	var version socks.Version
	var err error
	if options.Version != "" {
		version, err = socks.ParseVersion(options.Version)
	} else {
		version = socks.Version5
	}
	if err != nil {
		return nil, err
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	if version == socks.Version5 {
		outboundDialer = &relayDialer{Dialer: outboundDialer, server: options.ServerOptions.Build()}
	}
	outbound := &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeSOCKS, tag, options.Network.Build(), options.DialerOptions),
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		logger:    logger,
		client:    socks.NewClient(outboundDialer, options.ServerOptions.Build(), version, options.Username, options.Password),
		resolve:        version == socks.Version4,
		socks5Fallback: version == socks.Version5,
	}
	uotOptions := common.PtrValueOrDefault(options.UDPOverTCP)
	if uotOptions.Enabled {
		outbound.uotClient = &uot.Client{
			Dialer:  outbound.client,
			Version: uotOptions.Version,
		}
	}
	return outbound, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		if h.uotClient != nil {
			h.logger.InfoContext(ctx, "outbound UoT connect packet connection to ", destination)
			return h.uotClient.DialContext(ctx, network, destination)
		}
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if h.resolve && destination.IsDomain() {
		destinationAddresses, err := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, h.client, network, destination, destinationAddresses)
	}
	// Keep SOCKS5 remote DNS as the primary path. Resolve locally only when the
	// proxy rejects a domain destination for a network/address-related reason.
	if h.socks5Fallback && N.NetworkName(network) == N.NetworkTCP && destination.IsDomain() {
		conn, err := h.client.DialContext(ctx, network, destination)
		if err == nil || !isSOCKS5AddressFailure(err) || h.dnsRouter == nil {
			return conn, err
		}
		addresses, lookupErr := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if lookupErr != nil {
			return nil, E.Errors(err, E.Cause(lookupErr, "resolve destination for SOCKS5 fallback"))
		}
		if len(addresses) == 0 {
			return nil, err
		}
		fallbackConn, fallbackErr := N.DialSerial(ctx, h.client, network, destination, addresses)
		if fallbackErr != nil {
			return nil, E.Errors(err, E.Cause(fallbackErr, "retry SOCKS5 destination with resolved addresses"))
		}
		return fallbackConn, nil
	}
	return h.client.DialContext(ctx, network, destination)
}

func isSOCKS5AddressFailure(err error) bool {
	const replyPrefix = "socks5: request rejected, code="
	if err == nil {
		return false
	}
	replyCodeText, ok := strings.CutPrefix(err.Error(), replyPrefix)
	if !ok {
		return false
	}
	replyCode, parseErr := strconv.ParseUint(replyCodeText, 10, 8)
	if parseErr != nil {
		return false
	}
	switch byte(replyCode) {
	case socks5.ReplyCodeFailure,
		socks5.ReplyCodeNetworkUnreachable,
		socks5.ReplyCodeHostUnreachable,
		socks5.ReplyCodeConnectionRefused,
		socks5.ReplyCodeTTLExpired,
		socks5.ReplyCodeAddressTypeUnsupported:
		return true
	default:
		return false
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	if h.uotClient != nil {
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		return h.uotClient.ListenPacket(ctx, destination)
	}
	if h.resolve && destination.IsDomain() {
		destinationAddresses, err := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		packetConn, _, err := N.ListenSerial(ctx, h.client, destination, destinationAddresses)
		if err != nil {
			return nil, err
		}
		return packetConn, nil
	}
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.ListenPacket(ctx, destination)
}
