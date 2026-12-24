package route

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type timeoutPriorityOutbound struct {
	groupTestOutbound
	calls int
}

func (o *timeoutPriorityOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	o.calls++
	return nil, context.DeadlineExceeded
}

type timeoutPriorityManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m timeoutPriorityManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.outbounds[tag]
	return o, ok
}

type timeoutPriorityStore struct {
	fakeFakeIPStore
}

func (timeoutPriorityStore) Lookup(netip.Addr) (string, bool) {
	return "www.youtube.com", true
}

// Exercise the real router and connection manager. A timeout after a terminal
// route must never resume the rule walk at the lower MAC rule.
func TestTimeoutDoesNotFallThrough(t *testing.T) {
	const macString = "02:00:00:00:00:01"
	mac, err := net.ParseMAC(macString)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, destination, sniffed, selected string
	}{
		{"fakeip_conflict", "198.18.0.45:443", "example.com", "YouTube"},
		{"fakeip_no_sniff", "198.18.0.45:443", "", "YouTube"},
		{"ordinary_sniffed_youtube", "192.0.2.1:443", "www.youtube.com", "YouTube"},
		{"ordinary_unrelated", "192.0.2.1:443", "example.com", "Germany"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, _ := newLoggedRouter(t)
			youtube := &timeoutPriorityOutbound{groupTestOutbound: newGroupTestOutbound("test", "YouTube")}
			germany := &timeoutPriorityOutbound{groupTestOutbound: newGroupTestOutbound("test", "Germany")}
			router.outbound = timeoutPriorityManager{outbounds: map[string]adapter.Outbound{
				"YouTube": youtube, "Germany": germany,
			}}
			router.defaultOutbound = germany
			router.dnsTransport = fakeDNSTransportManager{fakeIP: fakeFakeIPTransport{
				store: timeoutPriorityStore{fakeFakeIPStore{prefix: netip.MustParsePrefix("198.18.0.0/15")}},
			}}
			router.connection = &ConnectionManager{logger: router.logger}
			require.NoError(t, router.Initialize([]option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{DomainSuffix: []string{"youtube.com"}},
						RuleAction: option.RuleAction{
							Action:       C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{Outbound: "YouTube"},
						},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{SourceMACAddress: []string{macString}},
						RuleAction: option.RuleAction{
							Action:       C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{Outbound: "Germany"},
						},
					},
				},
			}, nil))
			metadata := adapter.InboundContext{
				Inbound:          "tproxy-in",
				Source:           M.ParseSocksaddr("192.168.1.2:40000"),
				SourceMACAddress: mac,
				Destination:      M.ParseSocksaddr(tc.destination),
				Domain:           tc.sniffed,
			}
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			closed := make(chan error, 1)
			router.RouteConnectionEx(context.Background(), conn, metadata, func(err error) {
				closed <- err
			})
			select {
			case err := <-closed:
				require.ErrorIs(t, err, context.DeadlineExceeded)
			default:
				t.Fatal("the timed out connection was not closed")
			}
			if tc.selected == "YouTube" {
				require.Equal(t, 1, youtube.calls)
				require.Zero(t, germany.calls)
			} else {
				require.Zero(t, youtube.calls)
				require.Equal(t, 1, germany.calls)
			}
		})
	}
}
