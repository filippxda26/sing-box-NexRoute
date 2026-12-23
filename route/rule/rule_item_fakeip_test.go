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

// Regression: exercise real rule-set and MAC matchers with the metadata
// produced after FakeIP recovery and sniffing. A sniffed name must not hide
// the recovered FakeIP destination from domain rules.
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
		{"unrelated_fakeip_sniffed_youtube", N.NetworkTCP, C.ProtocolTLS, "example.com", "www.youtube.com", "198.18.0.46", "Germany"},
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

func TestFakeIPDomainPriorityMatchers(t *testing.T) {
	exact, err := NewDomainItem([]string{"www.youtube.com"}, nil)
	require.NoError(t, err)
	suffix, err := NewDomainItem(nil, []string{"youtube.com"})
	require.NoError(t, err)
	regex, err := NewDomainRegexItem([]string{`^www\.youtube\.com$`})
	require.NoError(t, err)

	for _, matcher := range []struct {
		name string
		item RuleItem
	}{
		{"exact", exact},
		{"suffix", suffix},
		{"keyword", NewDomainKeywordItem([]string{"youtube"})},
		{"regex", regex},
		{"adguard", NewAdGuardDomainItem([]string{"||youtube.com^"})},
	} {
		t.Run(matcher.name, func(t *testing.T) {
			for _, testCase := range []struct {
				name        string
				fakeIP      bool
				destination string
				sniffed     string
				want        bool
			}{
				{"fakeip_conflict", true, "www.youtube.com", "outer.example", true},
				{"fakeip_reverse_conflict", true, "outer.example", "www.youtube.com", false},
				{"fakeip_same", true, "www.youtube.com", "www.youtube.com", true},
				{"fakeip_no_sniff", true, "WWW.YOUTUBE.COM", "", true},
				{"fakeip_without_domain", true, "", "www.youtube.com", true},
				{"ordinary_conflict", false, "www.youtube.com", "outer.example", false},
				{"ordinary_reverse_conflict", false, "outer.example", "www.youtube.com", true},
				{"ordinary_no_sniff", false, "www.youtube.com", "", true},
				{"no_domain", false, "", "", false},
			} {
				t.Run(testCase.name, func(t *testing.T) {
					metadata := testMetadata(testCase.destination)
					metadata.FakeIP = testCase.fakeIP
					metadata.Domain = testCase.sniffed
					require.Equal(t, testCase.want, matcher.item.Match(&metadata))
				})
			}
		})
	}
}
