package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const echTestName = "ech.example."

// Synthetic opaque ECHConfigList bytes exercise DNS storage, not TLS validation.
type echCacheTransport struct {
	fakeDNSTransport
	answer func(*mDNS.Msg) *mDNS.Msg
}

func (s *echCacheTransport) Exchange(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
	s.queryCount.Add(1)
	return s.answer(q), nil
}

func echDNSAnswer(q *mDNS.Msg, ttl uint32, config []byte) *mDNS.Msg {
	r := new(mDNS.Msg).SetReply(q)
	if q.Question[0].Qtype == mDNS.TypeA {
		r.Answer = []mDNS.RR{&mDNS.A{
			Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: ttl},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		return r
	}
	for i, alpn := range []string{"h3", "http/1.1"} {
		r.Answer = append(r.Answer, &mDNS.HTTPS{SVCB: mDNS.SVCB{
			Hdr:      mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeHTTPS, Class: mDNS.ClassINET, Ttl: ttl},
			Priority: uint16(i + 1),
			Target:   ".",
			Value: []mDNS.SVCBKeyValue{
				&mDNS.SVCBAlpn{Alpn: []string{alpn}},
				&mDNS.SVCBNoDefaultAlpn{},
				&mDNS.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(192, 0, 2, 1)}},
				&mDNS.SVCBECHConfig{ECH: append([]byte(nil), config...)},
				&mDNS.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}},
			},
		}})
	}
	return r
}

func echNegativeAnswer(q *mDNS.Msg, rcode int, ttl uint32) *mDNS.Msg {
	r := new(mDNS.Msg).SetReply(q)
	r.Rcode = rcode
	r.Ns = []mDNS.RR{&mDNS.SOA{
		Hdr: mDNS.RR_Header{Name: "example.", Rrtype: mDNS.TypeSOA, Class: mDNS.ClassINET, Ttl: ttl},
		Ns: "ns.example.", Mbox: "hostmaster.example.", Minttl: ttl,
	}}
	return r
}

func echClient() *Client {
	return NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger()})
}

func echQuery(t *testing.T, c *Client, server adapter.DNSTransport, qtype uint16, options adapter.DNSQueryOptions) *mDNS.Msg {
	t.Helper()
	q := new(mDNS.Msg).SetQuestion(echTestName, qtype)
	r, err := c.Exchange(context.Background(), server, q, options, nil)
	require.NoError(t, err)
	require.NotNil(t, r)
	require.Equal(t, q.Id, r.Id)
	return r
}

func requireECHAnswer(t *testing.T, response *mDNS.Msg, config []byte) {
	t.Helper()
	require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
	require.Len(t, response.Answer, 2)
	for i, rr := range response.Answer {
		record, ok := rr.(*mDNS.HTTPS)
		require.True(t, ok)
		require.Equal(t, uint16(i+1), record.Priority)
		require.Equal(t, ".", record.Target)
		var foundECH, foundALPN, foundNoDefault bool
		for _, value := range record.Value {
			switch v := value.(type) {
			case *mDNS.SVCBECHConfig:
				require.Equal(t, config, v.ECH)
				foundECH = true
			case *mDNS.SVCBAlpn:
				require.Equal(t, []string{[]string{"h3", "http/1.1"}[i]}, v.Alpn)
				foundALPN = true
			case *mDNS.SVCBNoDefaultAlpn:
				foundNoDefault = true
			}
		}
		require.True(t, foundECH && foundALPN && foundNoDefault)
	}
}

func TestDNSHTTPSCache(t *testing.T) {
	oldECH := []byte{0, 4, 0xfe, 0x0d, 0, 0}
	newECH := []byte{0, 4, 0xfe, 0x0d, 0, 1}
	makeServer := func(tag string, ttl uint32, config []byte) *echCacheTransport {
		return &echCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: tag},
			answer: func(q *mDNS.Msg) *mDNS.Msg { return echDNSAnswer(q, ttl, config) }}
	}
	opts := adapter.DNSQueryOptions{}
	t.Run("preserve_all_records_and_copy", func(t *testing.T) {
		c := echClient()
		s := makeServer("primary", 60, oldECH)
		first := echQuery(t, c, s, mDNS.TypeHTTPS, opts)
		requireECHAnswer(t, first, oldECH)
		for _, v := range first.Answer[0].(*mDNS.HTTPS).Value {
			if ech, ok := v.(*mDNS.SVCBECHConfig); ok {
				ech.ECH[0] = 99
			}
		}
		cached := echQuery(t, c, s, mDNS.TypeHTTPS, opts)
		requireECHAnswer(t, cached, oldECH)
		require.Equal(t, int32(1), s.queryCount.Load())
		require.LessOrEqual(t, cached.Answer[0].Header().Ttl, uint32(60))
	})
	t.Run("question_and_transport_isolation", func(t *testing.T) {
		c := echClient()
		a, b := makeServer("primary", 60, oldECH), makeServer("secondary", 60, newECH)
		requireECHAnswer(t, echQuery(t, c, a, mDNS.TypeHTTPS, opts), oldECH)
		require.IsType(t, &mDNS.A{}, echQuery(t, c, a, mDNS.TypeA, opts).Answer[0])
		requireECHAnswer(t, echQuery(t, c, b, mDNS.TypeHTTPS, opts), newECH)
		requireECHAnswer(t, echQuery(t, c, a, mDNS.TypeHTTPS, opts), oldECH)
		require.Equal(t, int32(2), a.queryCount.Load())
		require.Equal(t, int32(1), b.queryCount.Load())
	})
	t.Run("refresh_after_expiry", func(t *testing.T) {
		c := echClient()
		s := makeServer("primary", 60, oldECH)
		r := echQuery(t, c, s, mDNS.TypeHTTPS, opts)
		key := c.newCacheKey(s, r.Question[0], r, opts)
		c.cache.AddWithLifetime(key, r.Copy(), time.Millisecond)
		s.answer = func(q *mDNS.Msg) *mDNS.Msg { return echDNSAnswer(q, 60, newECH) }
		require.Eventually(t, func() bool {
			r, _, stale := c.loadResponse(key)
			return r == nil && !stale
		}, time.Second, 5*time.Millisecond)
		requireECHAnswer(t, echQuery(t, c, s, mDNS.TypeHTTPS, opts), newECH)
		require.Equal(t, int32(2), s.queryCount.Load())
	})
	for _, code := range []int{mDNS.RcodeSuccess, mDNS.RcodeNameError} {
		name := "nodata"
		if code == mDNS.RcodeNameError {
			name = "nxdomain"
		}
		t.Run(name+"_cached_until_expiry", func(t *testing.T) {
			c := echClient()
			s := makeServer("primary", 60, oldECH)
			s.answer = func(q *mDNS.Msg) *mDNS.Msg { return echNegativeAnswer(q, code, 60) }
			r := echQuery(t, c, s, mDNS.TypeHTTPS, opts)
			require.Empty(t, r.Answer)
			require.Equal(t, code, r.Rcode)
			s.answer = func(q *mDNS.Msg) *mDNS.Msg { return echDNSAnswer(q, 60, newECH) }
			require.Empty(t, echQuery(t, c, s, mDNS.TypeHTTPS, opts).Answer)
			require.Equal(t, int32(1), s.queryCount.Load())
			key := c.newCacheKey(s, r.Question[0], r, opts)
			c.cache.AddWithLifetime(key, r.Copy(), time.Millisecond)
			require.Eventually(t, func() bool {
				r, _, _ := c.loadResponse(key)
				return r == nil
			}, time.Second, 5*time.Millisecond)
			requireECHAnswer(t, echQuery(t, c, s, mDNS.TypeHTTPS, opts), newECH)
		})
	}
	t.Run("family_hint_filter_must_not_leak_between_queries", func(t *testing.T) {
		c := echClient()
		s := makeServer("primary", 60, oldECH)
		for _, strategy := range []C.DomainStrategy{
			C.DomainStrategyIPv4Only, C.DomainStrategyIPv6Only, opts.Strategy,
			C.DomainStrategyIPv6Only, C.DomainStrategyIPv4Only, opts.Strategy,
		} {
			r := echQuery(t, c, s, mDNS.TypeHTTPS, adapter.DNSQueryOptions{Strategy: strategy})
			requireECHAnswer(t, r, oldECH)
			for _, rr := range r.Answer {
				var hasIPv4, hasIPv6 bool
				for _, value := range rr.(*mDNS.HTTPS).Value {
					hasIPv4 = hasIPv4 || value.Key() == mDNS.SVCB_IPV4HINT
					hasIPv6 = hasIPv6 || value.Key() == mDNS.SVCB_IPV6HINT
				}
				require.Equal(t, strategy != C.DomainStrategyIPv6Only, hasIPv4)
				require.Equal(t, strategy != C.DomainStrategyIPv4Only, hasIPv6)
			}
		}
		require.Equal(t, int32(3), s.queryCount.Load())
		q := new(mDNS.Msg).SetQuestion(echTestName, mDNS.TypeHTTPS)
		keys := make(map[string]bool)
		for _, strategy := range []C.DomainStrategy{C.DomainStrategyIPv4Only, C.DomainStrategyIPv6Only, opts.Strategy} {
			key := c.newCacheKey(s, q.Question[0], q, adapter.DNSQueryOptions{Strategy: strategy})
			require.False(t, keys[key.persistentName()])
			require.NotEqual(t, s.Tag(), key.persistentName(), "old persistent key must not be reused")
			keys[key.persistentName()] = true
		}
	})
	t.Run("zero_ttl_must_not_be_extended_by_other_records", func(t *testing.T) {
		c := echClient()
		s := makeServer("primary", 60, oldECH)
		s.answer = func(q *mDNS.Msg) *mDNS.Msg {
			r := echDNSAnswer(q, 60, oldECH)
			r.Answer[0].Header().Ttl = 0
			return r
		}
		r := echQuery(t, c, s, mDNS.TypeHTTPS, opts)
		require.Zero(t, r.Answer[0].Header().Ttl, "zero TTL was extended by another record")
		require.Zero(t, r.Answer[1].Header().Ttl)
		echQuery(t, c, s, mDNS.TypeHTTPS, opts)
		require.Equal(t, int32(2), s.queryCount.Load(), "zero TTL response must not be cached")
		// Explicit TTL rewrite is still honored, by design.
		ttl := uint32(60)
		r = echQuery(t, c, s, mDNS.TypeHTTPS, adapter.DNSQueryOptions{RewriteTTL: &ttl})
		require.Equal(t, ttl, r.Answer[0].Header().Ttl)
	})
}
