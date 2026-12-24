package fallback

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type echFallbackServer struct {
	dns.TransportAdapter
	exchange func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)
}

func (s *echFallbackServer) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (s *echFallbackServer) Reset() {}
func (s *echFallbackServer) Exchange(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
	return s.exchange(ctx, q)
}
func (s *echFallbackServer) ExchangeAsync(ctx context.Context, q *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(s.Exchange(ctx, q))
}

func TestDNSHTTPSFallback(t *testing.T) {
	// Use a delayed positive answer and an immediate negative answer.
	// The positive resolver respects cancellation.
	for _, code := range []int{mDNS.RcodeSuccess, mDNS.RcodeNameError} {
		name := "nodata"
		if code == mDNS.RcodeNameError {
			name = "nxdomain"
		}
		t.Run("fast_"+name, func(t *testing.T) {
			logger := log.NewNOPFactory().Logger()
			q := new(mDNS.Msg).SetQuestion("ech.example.", mDNS.TypeHTTPS)
			var positiveCalls atomic.Int32
			negative := &echFallbackServer{
				TransportAdapter: dns.NewTransportAdapter("test", "negative", nil),
				exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
					r := new(mDNS.Msg).SetReply(q)
					r.Rcode = code
					r.Ns = []mDNS.RR{&mDNS.SOA{
						Hdr: mDNS.RR_Header{Name: "example.", Rrtype: mDNS.TypeSOA, Class: mDNS.ClassINET, Ttl: 60},
						Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: 60,
					}}
					return r, nil
				},
			}
			positive := &echFallbackServer{
				TransportAdapter: dns.NewTransportAdapter("test", "positive", nil),
				exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
					positiveCalls.Add(1)
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(100 * time.Millisecond):
					}
					r := new(mDNS.Msg).SetReply(q)
					r.Answer = []mDNS.RR{&mDNS.HTTPS{SVCB: mDNS.SVCB{
						Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeHTTPS, Class: mDNS.ClassINET, Ttl: 60},
						Priority: 1, Target: ".",
						Value: []mDNS.SVCBKeyValue{&mDNS.SVCBAlpn{Alpn: []string{"h3"}}, &mDNS.SVCBECHConfig{ECH: []byte{0, 4, 0xfe, 0x0d, 0, 0}}},
					}}}
					return r, nil
				},
			}
			strategy, err := CreateStrategy("parallel", []adapter.DNSTransport{negative, positive}, logger, time.Second)
			require.NoError(t, err)
			group := &echFallbackServer{TransportAdapter: dns.NewTransportAdapter("fallback", "group", nil), exchange: strategy}
			client := dns.NewClient(dns.ClientOptions{Context: context.Background(), Logger: logger})
			first, err := client.Exchange(context.Background(), group, q, adapter.DNSQueryOptions{}, nil)
			require.NoError(t, err)
			second, err := client.Exchange(context.Background(), group, q.Copy(), adapter.DNSQueryOptions{}, nil)
			require.NoError(t, err)
			t.Logf("first rcode=%s answers=%d; cached rcode=%s answers=%d", mDNS.RcodeToString[first.Rcode], len(first.Answer), mDNS.RcodeToString[second.Rcode], len(second.Answer))
			require.Eventually(t, func() bool { return positiveCalls.Load() > 0 }, time.Second, time.Millisecond)
			// Diagnostic assertion: demonstrate whether a negative response
			// masks a usable HTTPS/ECH answer for the entire cache lifetime.
			require.NotEmpty(t, first.Answer, "negative reply won despite another resolver offering HTTPS/ECH")
			require.NotEmpty(t, second.Answer, "negative reply was cached")
		})
	}
}

// Negative answers remain valid when nobody has an HTTPS answer. A valid
// service binding without ECH is not treated as an error. Other query types
// and sequential groups keep their original first-success behavior.
func TestDNSHTTPSFallbackControls(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	makeServer := func(tag string, delay time.Duration, rcode int, positive bool) *echFallbackServer {
		return &echFallbackServer{
			TransportAdapter: dns.NewTransportAdapter("test", tag, nil),
			exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(delay):
				}
				r := new(mDNS.Msg).SetReply(q)
				r.Rcode = rcode
				if positive {
					r.Answer = []mDNS.RR{&mDNS.HTTPS{SVCB: mDNS.SVCB{
						Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeHTTPS, Class: mDNS.ClassINET, Ttl: 60},
						Priority: 1, Target: ".", Value: []mDNS.SVCBKeyValue{&mDNS.SVCBAlpn{Alpn: []string{"h3"}}},
					}}}
				}
				return r, nil
			},
		}
	}
	for _, tc := range []struct {
		name, strategy string
		qtype uint16
		secondDelay time.Duration
		secondRcode int
		positive, wantPositive bool
		timeout time.Duration
	}{
		{"valid_https_without_ech", "parallel", mDNS.TypeHTTPS, 20*time.Millisecond, mDNS.RcodeSuccess, true, true, time.Second},
		{"all_negative", "parallel", mDNS.TypeHTTPS, 20*time.Millisecond, mDNS.RcodeNameError, false, false, time.Second},
		{"negative_then_timeout", "parallel", mDNS.TypeHTTPS, time.Second, mDNS.RcodeSuccess, true, false, 50*time.Millisecond},
		{"negative_then_servfail", "parallel", mDNS.TypeHTTPS, 20*time.Millisecond, mDNS.RcodeServerFailure, false, false, time.Second},
		{"ordinary_a_unchanged", "parallel", mDNS.TypeA, 100*time.Millisecond, mDNS.RcodeSuccess, false, false, time.Second},
		{"ordinary_aaaa_unchanged", "parallel", mDNS.TypeAAAA, 100*time.Millisecond, mDNS.RcodeSuccess, false, false, time.Second},
		{"sequential_unchanged", "sequential", mDNS.TypeHTTPS, 20*time.Millisecond, mDNS.RcodeSuccess, true, false, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := makeServer("first", 0, mDNS.RcodeSuccess, false)
			second := makeServer("second", tc.secondDelay, tc.secondRcode, tc.positive)
			strategy, err := CreateStrategy(tc.strategy, []adapter.DNSTransport{first, second}, logger, tc.timeout)
			require.NoError(t, err)
			r, err := strategy(context.Background(), new(mDNS.Msg).SetQuestion("ech.example.", tc.qtype))
			require.NoError(t, err)
			require.Equal(t, mDNS.RcodeSuccess, r.Rcode)
			require.Equal(t, tc.wantPositive, len(r.Answer) != 0)
		})
	}
}
