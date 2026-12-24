//go:build with_quic && with_utls

package vless_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	stdjson "encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/parser/link"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Opt-in only. Read the actual server credentials locally and create a
// separate outbound-only box. Never print or commit the supplied config.
// No inbound, TUN, firewall rules, cache file or Clash API is started.
func TestVLESSLiveHTTP3(t *testing.T) {
	runLiveHTTP3(t, os.Getenv("NEXROUTE_LIVE_LINK_FILE"), "", nil)
}

// Use independent outbound-only boxes so an unsupported node cannot prevent
// the other nodes from running. DNS and ECH inputs are shared across all cases.
func TestGermanyNodesLiveHTTP3(t *testing.T) {
	dir := os.Getenv("NEXROUTE_LIVE_NODES_DIR")
	reality := os.Getenv("NEXROUTE_LIVE_LINK_FILE")
	if dir == "" || reality == "" {
		t.Skip("set NEXROUTE_LIVE_NODES_DIR and NEXROUTE_LIVE_LINK_FILE")
	}
	pinned, ech := liveBrowserLeaksDNS(t)
	for _, node := range []struct {
		name, file string
	}{
		{name: "reality", file: reality},
		{name: "ws", file: filepath.Join(dir, "ws.json")},
		{name: "xhttp", file: filepath.Join(dir, "xhttp.json")},
		{name: "trojan_grpc", file: filepath.Join(dir, "trojan-grpc.json")},
		{name: "direct"},
	} {
		t.Run(node.name, func(t *testing.T) {
			runLiveHTTP3(t, node.file, pinned, ech)
		})
	}
}

func runLiveHTTP3(t *testing.T, linkPath, sharedEndpoint string, sharedECH []byte) {
	configPath := os.Getenv("NEXROUTE_LIVE_CONFIG")
	compareNodes := sharedEndpoint != ""
	directOnly := compareNodes && linkPath == ""
	if !directOnly && configPath == "" && linkPath == "" {
		t.Skip("set NEXROUTE_LIVE_LINK_FILE or NEXROUTE_LIVE_CONFIG to a private local file")
	}
	tag := os.Getenv("NEXROUTE_LIVE_OUTBOUND")
	if tag == "" {
		tag = "Germany"
	}
	node := os.Getenv("NEXROUTE_LIVE_NODE")
	if node == "" {
		node = "reality-Germany"
	}
	var config struct {
		Outbounds []stdjson.RawMessage `json:"outbounds"`
		Providers []stdjson.RawMessage `json:"providers"`
	}
	if directOnly {
		raw, err := stdjson.Marshal(map[string]string{"type": "direct", "tag": tag})
		require.NoError(t, err)
		config.Outbounds = []stdjson.RawMessage{raw}
	} else if linkPath != "" {
		// Read the actual node already loaded by the router. NexRoute's
		// clash_api command returns a status and a JSON-encoded body.
		data, err := os.ReadFile(linkPath)
		if err != nil {
			t.Fatal("cannot read private node export")
		}
		var exported struct {
			Status int    `json:"status"`
			Body   string `json:"body"`
		}
		if err := stdjson.Unmarshal(data, &exported); err != nil {
			t.Fatal("invalid node export JSON")
		}
		require.Equal(t, http.StatusOK, exported.Status, "router node export HTTP status")
		var body struct {
			URL string `json:"url"`
		}
		if err := stdjson.Unmarshal([]byte(exported.Body), &body); err != nil {
			t.Fatal("invalid node export response")
		}
		parsed, err := link.ParseSubscriptionLink(body.URL)
		if err != nil {
			t.Fatal("cannot parse exported node")
		}
		if !compareNodes {
			require.Equal(t, "vless", parsed.Type)
		}
		switch opts := parsed.Options.(type) {
		case *option.VLESSOutboundOptions:
			if !compareNodes {
				require.NotNil(t, opts.TLS, "exported node must use TLS")
				require.NotNil(t, opts.TLS.Reality, "exported node must use REALITY")
				require.True(t, opts.TLS.Reality.Enabled, "exported node must use REALITY")
			}
			encoding := "xudp (default)"
			if opts.PacketEncoding != nil {
				encoding = *opts.PacketEncoding
				if encoding == "" {
					encoding = "plain UDP"
				}
			}
			transport := "tcp"
			if opts.Transport != nil {
				transport = opts.Transport.Type
			}
			t.Logf("router-exported node: protocol=vless transport=%s packet encoding=%s reality=%v", transport, encoding, opts.TLS != nil && opts.TLS.Reality != nil && opts.TLS.Reality.Enabled)
		case *option.TrojanOutboundOptions:
			require.True(t, compareNodes, "Trojan is only supported in node comparison")
			transport := "tcp"
			if opts.Transport != nil {
				transport = opts.Transport.Type
			}
			t.Logf("router-exported node: protocol=trojan transport=%s", transport)
		default:
			t.Fatal("unsupported node protocol in comparison")
		}
		parsed.Tag = tag
		raw, err := parsed.MarshalJSONContext(context.Background())
		if err != nil {
			t.Fatal("cannot encode exported node options")
		}
		config.Outbounds = []stdjson.RawMessage{raw}
	} else {
		data, err := os.ReadFile(configPath)
		require.NoError(t, err, "read local configuration")
		if err := stdjson.Unmarshal(data, &config); err != nil {
			t.Fatal("invalid local JSON configuration")
		}
	}
	var selected stdjson.RawMessage
	var selectedType string
	var providerTags []string
	for _, raw := range config.Outbounds {
		var meta struct {
			Tag       string   `json:"tag"`
			Type      string   `json:"type"`
			Detour    string   `json:"detour"`
			Providers []string `json:"providers"`
			Outbounds []string `json:"outbounds"`
		}
		if err := stdjson.Unmarshal(raw, &meta); err != nil {
			t.Fatal("invalid outbound metadata")
		}
		if meta.Tag == tag {
			require.Empty(t, meta.Detour, "test requires a standalone outbound or provider-only selector")
			selected = raw
			selectedType = meta.Type
			if selectedType == "selector" {
				require.Empty(t, meta.Outbounds, "test supports provider-only selectors")
				require.NotEmpty(t, meta.Providers, "selector has no providers")
				providerTags = meta.Providers
			} else if compareNodes {
				require.True(t, selectedType == "vless" || selectedType == "trojan" || (directOnly && selectedType == "direct"), "unexpected node protocol")
			} else {
				require.Equal(t, "vless", selectedType)
			}
			break
		}
	}
	require.True(t, len(selected) != 0, "selected outbound not found")
	// The router's DNS tags and interface bindings are not available in a
	// separate WSL process. Preserve protocol/server/TLS/packet encoding,
	// but use local name resolution and the test host's normal network.
	var fields map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(selected, &fields); err != nil {
		t.Fatal("invalid selected outbound")
	}
	for _, name := range []string{"domain_resolver", "domain_strategy", "bind_interface", "inet4_bind_address", "inet6_bind_address", "routing_mark", "protect_path", "netns", "network_strategy", "network_type", "fallback_network_type", "fallback_delay"} {
		delete(fields, name)
	}
	// A subscription must be fetched through direct, not through the empty
	// selector that is waiting for its own subscription.
	const directTag = "live-test-direct"
	const plainTag = "live-test-plain-udp"
	compareTransport := !compareNodes && os.Getenv("NEXROUTE_LIVE_COMPARE_TRANSPORT") == "1"
	var providers []stdjson.RawMessage
	if selectedType == "selector" {
		delete(fields, "default")
		for _, providerTag := range providerTags {
			var found bool
			for _, raw := range config.Providers {
				var meta struct {
					Tag  string `json:"tag"`
					Type string `json:"type"`
				}
				if err := stdjson.Unmarshal(raw, &meta); err != nil {
					t.Fatal("invalid provider metadata")
				}
				if meta.Tag != providerTag {
					continue
				}
				require.Equal(t, "remote", meta.Type, "test expects a remote subscription")
				var providerFields map[string]stdjson.RawMessage
				if err := stdjson.Unmarshal(raw, &providerFields); err != nil {
					t.Fatal("invalid selected provider")
				}
				// Keep URL, headers, filters, and import overrides. Disable
				// scheduled updates and health probes in this isolated test.
				delete(providerFields, "update_interval")
				delete(providerFields, "health_check")
				providerFields["download_detour"], _ = stdjson.Marshal(directTag)
				cleaned, err := stdjson.Marshal(providerFields)
				require.NoError(t, err)
				providers = append(providers, cleaned)
				found = true
				break
			}
			require.True(t, found, "selected provider not found: %s", providerTag)
		}
	}
	selected, err := stdjson.Marshal(fields)
	require.NoError(t, err)
	direct, err := stdjson.Marshal(map[string]string{"type": "direct", "tag": directTag})
	require.NoError(t, err)
	outboundConfigs := []stdjson.RawMessage{direct, selected}
	var plainSkip string
	if compareTransport {
		require.Equal(t, "vless", selectedType, "transport comparison requires the exported static node")
		var meta struct {
			Flow           string  `json:"flow"`
			PacketEncoding *string `json:"packet_encoding"`
		}
		if err := stdjson.Unmarshal(selected, &meta); err != nil {
			t.Fatal("cannot read node transport metadata")
		}
		require.True(t, meta.PacketEncoding == nil || *meta.PacketEncoding == "xudp", "comparison requires XUDP on the original node")
		t.Logf("original VLESS flow=%q", meta.Flow)
		if meta.Flow != "" {
			// Plain VLESS CommandUDP is incompatible with Vision in the
			// VLESS protocol implementation. Never clear the user's flow
			// or misclassify a flow mismatch as an ECH-specific failure.
			plainSkip = "plain VLESS UDP is incompatible with configured flow; server support not established"
		} else {
			var plainFields map[string]stdjson.RawMessage
			if err := stdjson.Unmarshal(selected, &plainFields); err != nil {
				t.Fatal("cannot clone node options")
			}
			plainFields["tag"], _ = stdjson.Marshal(plainTag)
			plainFields["packet_encoding"] = stdjson.RawMessage(`""`)
			plain, err := stdjson.Marshal(plainFields)
			require.NoError(t, err)
			outboundConfigs = append(outboundConfigs, plain)
		}
	}
	isolated, err := stdjson.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": outboundConfigs,
		"providers": providers,
		"dns": map[string]any{
			"servers": []map[string]string{{"type": "local", "tag": "local"}},
			"final":   "local",
		},
		"route": map[string]string{"final": directTag, "default_domain_resolver": "local"},
	})
	require.NoError(t, err)
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, isolated)
	if err != nil {
		t.Fatal("cannot decode isolated options; check local config")
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal("cannot create isolated outbound; check local config")
	}
	if err := instance.PreStart(); err != nil {
		t.Fatal("cannot start isolated outbound; check local config")
	}
	defer instance.Close()
	outbound, ok := instance.Outbound().Outbound(tag)
	require.True(t, ok)
	if selectedType == "selector" {
		selector, ok := outbound.(interface {
			All() []string
			SelectOutbound(string) bool
		})
		require.True(t, ok, "outbound is not a selectable group")
		var actualTag string
		var candidate adapter.Outbound
		// Native remote providers fetch asynchronously after PreStart.
		// Match the exact node name or its provider-qualified runtime tag.
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			matched := func() bool {
				for _, member := range selector.All() {
					matches := member == node
					for _, providerTag := range providerTags {
						matches = matches || member == providerTag+"/"+node
					}
					if !matches {
						continue
					}
					current, loaded := instance.Outbound().Outbound(member)
					if loaded && selector.SelectOutbound(member) {
						actualTag, candidate = member, current
						return true
					}
				}
				return false
			}()
			if matched {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if candidate == nil {
			members := selector.All()
			t.Logf("provider selector member count: %d", len(members))
			for _, member := range members {
				if !strings.Contains(member, "://") {
					t.Logf("available member: %s", member)
				}
			}
			t.Fatal("subscription did not load the requested node; use router node export")
		}
		require.Equal(t, "vless", candidate.Type(), "selected node must be VLESS")
		t.Logf("selected provider node: %s (%s)", actualTag, candidate.Type())
		// Dial the exact resolved member, not the default direct outbound.
		outbound = candidate
	} else {
		t.Logf("selected static node: %s (%s)", outbound.Tag(), outbound.Type())
	}

	// Each case gets an independent session cache. The direct comparison is
	// opt-in; the test host must itself have a direct route to the destination.
	type liveTarget struct {
		name, url string
		dialer    adapter.Outbound
		ech       []byte
		pinned    string
		curves    []tls.CurveID
		skip      string
	}
	attemptCount := 2
	targets := []liveTarget{
		{name: "control", url: "https://fp.impersonate.pro/api/http3", dialer: outbound},
		{name: "browserleaks", url: "https://quic.browserleaks.com/", dialer: outbound, pinned: os.Getenv("NEXROUTE_LIVE_BROWSERLEAKS_ADDR")},
	}
	if compareNodes {
		const browserLeaksURL = "https://quic.browserleaks.com/"
		attemptCount = 1
		targets = []liveTarget{
			{name: "no_ech", url: browserLeaksURL, dialer: outbound, pinned: sharedEndpoint},
			{name: "ech", url: browserLeaksURL, dialer: outbound, pinned: sharedEndpoint, ech: sharedECH},
		}
	} else if compareTransport {
		pinned, ech := liveBrowserLeaksDNS(t)
		directOutbound, ok := instance.Outbound().Outbound(directTag)
		require.True(t, ok)
		require.Equal(t, "direct", directOutbound.Type())
		var plainOutbound adapter.Outbound
		if plainSkip == "" {
			plainOutbound, ok = instance.Outbound().Outbound(plainTag)
			require.True(t, ok)
			require.Equal(t, "vless", plainOutbound.Type())
		}
		const browserLeaksURL = "https://quic.browserleaks.com/"
		// First handshakes only, no session reuse: the original failure
		// occurs before the first handshake completes.
		attemptCount = 1
		targets = nil
		for _, path := range []struct {
			name   string
			dialer adapter.Outbound
			skip   string
		}{
			{name: "xudp", dialer: outbound},
			{name: "direct", dialer: directOutbound},
			{name: "plain_udp", dialer: plainOutbound, skip: plainSkip},
		} {
			for _, group := range []struct {
				name   string
				curves []tls.CurveID
			}{
				// Keep the same hybrid-capable preference as the known
				// reproducer. X25519-only is the size/curve control.
				{name: "hybrid", curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
				{name: "x25519", curves: []tls.CurveID{tls.X25519}},
			} {
				for _, echEnabled := range []bool{false, true} {
					mode := "no_ech"
					var config []byte
					if echEnabled {
						mode = "ech"
						config = ech
					}
					targets = append(targets, liveTarget{
						name: path.name + "_" + group.name + "_" + mode,
						url: browserLeaksURL, dialer: path.dialer, pinned: pinned,
						ech: config, curves: group.curves, skip: path.skip,
					})
				}
			}
		}
	} else if os.Getenv("NEXROUTE_LIVE_COMPARE_ECH") == "1" {
		pinned, ech := liveBrowserLeaksDNS(t)
		directOutbound, ok := instance.Outbound().Outbound(directTag)
		require.True(t, ok)
		require.Equal(t, "direct", directOutbound.Type())
		const browserLeaksURL = "https://quic.browserleaks.com/"
		targets = []liveTarget{
			{name: "germany_no_ech", url: browserLeaksURL, dialer: outbound, pinned: pinned},
			{name: "germany_ech", url: browserLeaksURL, dialer: outbound, pinned: pinned, ech: ech},
			{name: "direct_no_ech", url: browserLeaksURL, dialer: directOutbound, pinned: pinned},
			{name: "direct_ech", url: browserLeaksURL, dialer: directOutbound, pinned: pinned, ech: ech},
		}
	} else if value := os.Getenv("NEXROUTE_LIVE_ECH"); value != "" {
		ech, err := base64.StdEncoding.DecodeString(value)
		require.NoError(t, err)
		targets[1].ech = ech
	}
	// A fresh HTTP/3 transport for each request; no HTTP/2 or HTTP/1 fallback.
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			if target.skip != "" {
				t.Skip(target.skip)
			}
			curves := target.curves
			if len(curves) == 0 {
				curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
			}
			t.Logf("configured TLS groups=%v, ECH requested=%v", curves, len(target.ech) != 0)
			cache := tls.NewLRUClientSessionCache(4)
			for attempt := 1; attempt <= attemptCount; attempt++ {
				requestCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				tlsConfig := &tls.Config{
					MinVersion:         tls.VersionTLS13,
					ClientSessionCache: cache,
					CurvePreferences:   curves,
				}
				tlsConfig.EncryptedClientHelloConfigList = target.ech
				transport := &http3.Transport{
					TLSClientConfig: tlsConfig,
					Dial: func(ctx context.Context, address string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
						destination := M.ParseSocksaddr(address)
						if target.pinned != "" {
							destination = M.ParseSocksaddr(target.pinned)
						}
						udpConn, err := target.dialer.DialContext(ctx, N.NetworkUDP, destination)
						if err != nil {
							return nil, err
						}
						quicConn, err := quic.DialEarlyConn(ctx, udpConn, tlsCfg, cfg)
						if err != nil {
							udpConn.Close()
							return nil, err
						}
						go func() {
							<-quicConn.Context().Done()
							udpConn.Close()
						}()
						return quicConn, nil
					},
				}
				func() {
					defer cancel()
					defer transport.Close()
					request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target.url, nil)
					require.NoError(t, err)
					response, err := (&http.Client{Transport: transport}).Do(request)
					require.NoError(t, err, "attempt %d", attempt)
					defer response.Body.Close()
					_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
					require.NoError(t, err)
					require.Equal(t, 3, response.ProtoMajor, "HTTP/3 required")
					require.NotNil(t, response.TLS)
					if len(target.ech) != 0 {
						require.True(t, response.TLS.ECHAccepted, "ECH was not accepted")
					}
					t.Logf("attempt %d: %s %d, resumed=%v, ECH accepted=%v", attempt, response.Proto, response.StatusCode, response.TLS.DidResume, response.TLS.ECHAccepted)
					require.False(t, strings.HasPrefix(response.Status, "5"), "server error")
				}()
			}
		})
	}
}

// Query the same resolver for HTTPS and A records just once, then pin every
// comparison to the same real IPv4 endpoint and exact ECHConfigList.
func liveBrowserLeaksDNS(t *testing.T) (string, []byte) {
	t.Helper()
	resolver := os.Getenv("NEXROUTE_LIVE_DNS")
	if resolver == "" {
		resolver = "192.168.1.1:53"
	}
	const host = "quic.browserleaks.com."
	exchange := func(qtype uint16) *mDNS.Msg {
		t.Helper()
		query := new(mDNS.Msg)
		query.SetQuestion(host, qtype)
		query.SetEdns0(1232, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		response, _, err := (&mDNS.Client{Net: "udp", Timeout: 5 * time.Second}).ExchangeContext(ctx, query, resolver)
		cancel()
		if err != nil || response == nil || response.Truncated {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			response, _, err = (&mDNS.Client{Net: "tcp", Timeout: 5 * time.Second}).ExchangeContext(ctx, query, resolver)
			cancel()
		}
		require.NoError(t, err, "DNS query type %d", qtype)
		require.NotNil(t, response)
		require.Equal(t, mDNS.RcodeSuccess, response.Rcode, "DNS query type %d", qtype)
		return response
	}
	var ech []byte
	var bestPriority uint16
	for _, rr := range exchange(mDNS.TypeHTTPS).Answer {
		record, ok := rr.(*mDNS.HTTPS)
		if !ok || record.Priority == 0 || (record.Target != "." && !strings.EqualFold(record.Target, host)) {
			continue
		}
		var recordECH []byte
		var h3 bool
		port := uint16(443)
		for _, value := range record.Value {
			switch value := value.(type) {
			case *mDNS.SVCBECHConfig:
				recordECH = value.ECH
			case *mDNS.SVCBAlpn:
				for _, alpn := range value.Alpn {
					h3 = h3 || alpn == "h3"
				}
			case *mDNS.SVCBPort:
				port = value.Port
			}
		}
		if h3 && port == 443 && len(recordECH) > 0 && (bestPriority == 0 || record.Priority < bestPriority) {
			ech, bestPriority = append([]byte(nil), recordECH...), record.Priority
		}
	}
	require.NotEmpty(t, ech, "no HTTPS record with h3 and ECH for port 443")
	var pinned string
	fakeIPRange := netip.MustParsePrefix("198.18.0.0/15")
	for _, rr := range exchange(mDNS.TypeA).Answer {
		record, ok := rr.(*mDNS.A)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(record.A)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || fakeIPRange.Contains(ip) {
			continue
		}
		pinned = net.JoinHostPort(ip.String(), "443")
		break
	}
	require.NotEmpty(t, pinned, "no real IPv4 address returned; FakeIP is not valid for this comparison")
	t.Logf("shared DNS endpoint: %s, ECHConfigList bytes=%d, HTTPS priority=%d", pinned, len(ech), bestPriority)
	return pinned, ech
}
