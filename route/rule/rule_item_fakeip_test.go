package rule

import (
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Diagnostic regression: exercise real rule-set and MAC matchers with the
// metadata produced after FakeIP recovery and sniffing. The desired behavior
// under investigation is that a FakeIP destination is not hidden by a
// different sniffed name. A failure demonstrates this policy mismatch, not
// that the same mismatch necessarily occurs in live traffic.
func TestFakeIPDomainPriority(t *testing.T) {
	mac, err := net.ParseMAC("02:00:00:00:00:01")
	require.NoError(t, err)

	youtubeSet := newRemoteRuleSetForTest("YouTube-youtube-community-ruleset",
		headlessDefaultRule(t, func(rule *abstractDefaultRule) {
			addDestinationAddressItem(t, rule, nil, []string{"youtube.com", "googlevideo.com"})
		}),
	)
	googlePlaySet := newRemoteRuleSetForTest("YouTube-google_play-community-ruleset",
		headlessDefaultRule(t, func(rule *abstractDefaultRule) {
			addDestinationAddressItem(t, rule, []string{"play.google.com"}, nil)
		}),
	)
	youtube := routeRuleForTest(func(rule *abstractDefaultRule) {
		addRuleSetItem(rule, &RuleSetItem{
			setList: []adapter.RuleSet{youtubeSet, googlePlaySet},
		})
	})
	germany := routeRuleForTest(func(rule *abstractDefaultRule) {
		addOtherItem(rule, NewSourceMACAddressItem([]string{mac.String()}))
	})

	for _, testCase := range []struct {
		name        string
		network     string
		protocol    string
		destination string
		sniffed     string
		fakeIP      string
		want        string
	}{
		{"tcp_same_name", N.NetworkTCP, C.ProtocolTLS, "www.youtube.com", "www.youtube.com", "198.18.0.45", "YouTube"},
		{"tcp_no_sniffed_name", N.NetworkTCP, "", "www.youtube.com", "", "198.18.0.45", "YouTube"},
		{"tcp_conflicting_name", N.NetworkTCP, C.ProtocolTLS, "www.youtube.com", "outer.example", "198.18.0.45", "YouTube"},
		{"quic_same_name", N.NetworkUDP, C.ProtocolQUIC, "video.googlevideo.com", "video.googlevideo.com", "2001:2::16", "YouTube"},
		{"quic_no_sniffed_name", N.NetworkUDP, C.ProtocolQUIC, "video.googlevideo.com", "", "2001:2::16", "YouTube"},
		{"quic_conflicting_name", N.NetworkUDP, C.ProtocolQUIC, "video.googlevideo.com", "outer.example", "2001:2::16", "YouTube"},
		{"unrelated_fakeip", N.NetworkTCP, C.ProtocolTLS, "example.com", "example.com", "198.18.0.46", "Germany"},
		{"ordinary_sniffed_youtube", N.NetworkTCP, C.ProtocolTLS, "", "www.youtube.com", "", "YouTube"},
		{"ordinary_unrelated", N.NetworkTCP, C.ProtocolTLS, "", "example.com", "", "Germany"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			metadata := testMetadata(testCase.destination)
			metadata.Network = testCase.network
			metadata.Protocol = testCase.protocol
			metadata.Domain = testCase.sniffed
			metadata.SourceMACAddress = mac
			if testCase.fakeIP != "" {
				metadata.FakeIP = true
				metadata.OriginDestination = M.Socksaddr{
					Addr: netip.MustParseAddr(testCase.fakeIP),
					Port: 443,
				}
			} else {
				metadata.Destination = M.Socksaddr{
					Addr: netip.MustParseAddr("203.0.113.1"),
					Port: 443,
				}
			}

			selected := "direct"
			// Mirror the router's first-match ordering for these two rules.
			metadata.ResetRuleCache()
			if youtube.Match(&metadata) {
				selected = "YouTube"
			} else {
				metadata.ResetRuleCache()
				if germany.Match(&metadata) {
					selected = "Germany"
				}
			}

			require.Equal(t, testCase.want, selected,
				"FakeIP=%v destination=%q sniffed=%q protocol=%q",
				metadata.FakeIP, metadata.Destination.Fqdn, metadata.Domain, metadata.Protocol)
		})
	}
}
