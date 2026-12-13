package socks

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	socksProtocol "github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"github.com/stretchr/testify/require"
)

type staticDNSLookup struct {
	addresses []netip.Addr
}

func (r staticDNSLookup) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses, nil
}

func TestSOCKS5FallbackTriesResolvedAddressesInOrder(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	requests := make(chan M.Socksaddr, 3)
	serverErrors := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		replies := []byte{
			socks5.ReplyCodeHostUnreachable,
			socks5.ReplyCodeHostUnreachable,
			socks5.ReplyCodeSuccess,
		}
		for _, replyCode := range replies {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			reader := bufio.NewReader(conn)
			if _, acceptErr = socks5.ReadAuthRequest(reader); acceptErr != nil {
				_ = conn.Close()
				serverErrors <- acceptErr
				return
			}
			if acceptErr = socks5.WriteAuthResponse(conn, socks5.AuthResponse{Method: socks5.AuthTypeNotRequired}); acceptErr != nil {
				_ = conn.Close()
				serverErrors <- acceptErr
				return
			}
			request, requestErr := socks5.ReadRequest(reader)
			if requestErr != nil {
				_ = conn.Close()
				serverErrors <- requestErr
				return
			}
			requests <- request.Destination
			if requestErr = socks5.WriteResponse(conn, socks5.Response{ReplyCode: replyCode}); requestErr != nil {
				_ = conn.Close()
				serverErrors <- requestErr
				return
			}
			if replyCode == socks5.ReplyCodeSuccess {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
				return
			}
			_ = conn.Close()
		}
	}()

	ipv6 := netip.MustParseAddr("2001:db8::1")
	ipv4 := netip.MustParseAddr("192.0.2.1")
	proxyAddress := M.ParseSocksaddr(listener.Addr().String())
	h := &Outbound{
		Adapter:   outboundAdapter.NewAdapter("socks", "test", nil, nil),
		dnsRouter: staticDNSLookup{addresses: []netip.Addr{ipv6, ipv4}},
		logger:    log.NewNOPFactory().Logger(),
		client: socksProtocol.NewClient(
			N.SystemDialer,
			proxyAddress,
			socksProtocol.Version5,
			"",
			"",
		),
		socks5Fallback: true,
	}

	conn, err := h.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.NotNil(t, conn)
	require.NoError(t, conn.Close())

	nextRequest := func() M.Socksaddr {
		t.Helper()
		select {
		case destination := <-requests:
			return destination
		case serverErr := <-serverErrors:
			require.NoError(t, serverErr)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for SOCKS5 request")
		}
		return M.Socksaddr{}
	}
	require.Equal(t, M.ParseSocksaddr("example.com:443"), nextRequest())
	require.Equal(t, M.SocksaddrFrom(ipv6, 443), nextRequest())
	require.Equal(t, M.SocksaddrFrom(ipv4, 443), nextRequest())

	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("SOCKS5 test server did not stop")
	}
	select {
	case serverErr := <-serverErrors:
		require.NoError(t, serverErr)
	default:
	}
}

func TestIsSOCKS5AddressFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "host unreachable", err: errors.New("socks5: request rejected, code=4"), want: true},
		{name: "network unreachable", err: errors.New("socks5: request rejected, code=3"), want: true},
		{name: "address type unsupported", err: errors.New("socks5: request rejected, code=8"), want: true},
		{name: "request not allowed", err: errors.New("socks5: request rejected, code=2"), want: false},
		{name: "authentication failure", err: errors.New("socks5: incorrect user name or password"), want: false},
		{name: "proxy transport failure", err: errors.New("connection refused"), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, isSOCKS5AddressFailure(test.err))
		})
	}
}
