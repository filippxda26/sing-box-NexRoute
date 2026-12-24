//go:build with_quic && with_utls

package vless_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	stdjson "encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Opt-in only. Read the actual server credentials locally and create a
// separate outbound-only box. Never print or commit the supplied config.
// No inbound, TUN, firewall rules, cache file or Clash API is started.
func TestVLESSLiveHTTP3(t *testing.T) {
	configPath := os.Getenv("NEXROUTE_LIVE_CONFIG")
	if configPath == "" {
		t.Skip("set NEXROUTE_LIVE_CONFIG to a private local sing-box JSON config")
	}
	tag := os.Getenv("NEXROUTE_LIVE_OUTBOUND")
	if tag == "" {
		tag = "reality-Germany"
	}
	data, err := os.ReadFile(configPath)
	require.NoError(t, err, "read local configuration")
	var config struct {
		Outbounds []stdjson.RawMessage `json:"outbounds"`
	}
	if err := stdjson.Unmarshal(data, &config); err != nil {
		t.Fatal("invalid local JSON configuration")
	}
	var selected stdjson.RawMessage
	for _, raw := range config.Outbounds {
		var meta struct {
			Tag    string `json:"tag"`
			Type   string `json:"type"`
			Detour string `json:"detour"`
		}
		if err := stdjson.Unmarshal(raw, &meta); err != nil {
			t.Fatal("invalid outbound metadata")
		}
		if meta.Tag == tag {
			require.Equal(t, "vless", meta.Type)
			require.Empty(t, meta.Detour, "test requires a standalone VLESS outbound")
			selected = raw
			break
		}
	}
	require.NotEmpty(t, selected, "selected outbound not found")
	// The router's DNS tags and interface bindings are not available in a
	// separate WSL process. Preserve the protocol/server/TLS/packet encoding,
	// but use local name resolution and the test host's normal network.
	var fields map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(selected, &fields); err != nil {
		t.Fatal("invalid selected outbound")
	}
	for _, name := range []string{"domain_resolver", "domain_strategy", "bind_interface", "inet4_bind_address", "inet6_bind_address", "routing_mark", "protect_path", "netns", "network_strategy", "network_type", "fallback_network_type", "fallback_delay"} {
		delete(fields, name)
	}
	selected, err = stdjson.Marshal(fields)
	require.NoError(t, err)
	isolated, err := stdjson.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []stdjson.RawMessage{selected},
		"dns": map[string]any{
			"servers": []map[string]string{{"type": "local", "tag": "local"}},
			"final":   "local",
		},
		"route": map[string]string{"final": tag, "default_domain_resolver": "local"},
	})
	require.NoError(t, err)
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, isolated)
	if err != nil {
		t.Fatal("cannot decode isolated VLESS options; check local config")
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal("cannot create isolated VLESS outbound; check local config")
	}
	require.NoError(t, instance.PreStart())
	defer instance.Close()
	outbound, ok := instance.Outbound().Outbound(tag)
	require.True(t, ok)

	// A fresh HTTP/3 transport for each request; no HTTP/2 or HTTP/1 fallback.
	// Keep a session cache for the repeated connection to the same endpoint.
	for _, target := range []struct {
		name, url string
	}{
		{"control", "https://fp.impersonate.pro/api/http3"},
		{"browserleaks", "https://quic.browserleaks.com/"},
	} {
		t.Run(target.name, func(t *testing.T) {
			cache := tls.NewLRUClientSessionCache(4)
			for attempt := 1; attempt <= 2; attempt++ {
				requestCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				tlsConfig := &tls.Config{
					MinVersion:         tls.VersionTLS13,
					ClientSessionCache: cache,
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
				}
				// Optional real ECHConfigList from DNS HTTPS record, base64.
				// It is public metadata, not the VLESS server's private key.
				if target.name == "browserleaks" {
					if value := os.Getenv("NEXROUTE_LIVE_ECH"); value != "" {
						ech, err := base64.StdEncoding.DecodeString(value)
						require.NoError(t, err)
						tlsConfig.EncryptedClientHelloConfigList = ech
					}
				}
				transport := &http3.Transport{
					TLSClientConfig: tlsConfig,
					Dial: func(ctx context.Context, address string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
						destination := M.ParseSocksaddr(address)
						// Optional pinned real destination to compare with the
						// browser without changing the TLS server name.
						if target.name == "browserleaks" {
							if pinned := os.Getenv("NEXROUTE_LIVE_BROWSERLEAKS_ADDR"); pinned != "" {
								destination = M.ParseSocksaddr(pinned)
							}
						}
						udpConn, err := outbound.DialContext(ctx, N.NetworkUDP, destination)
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
					t.Logf("attempt %d: %s %d, resumed=%v, ECH accepted=%v", attempt, response.Proto, response.StatusCode, response.TLS.DidResume, response.TLS.ECHAccepted)
					require.False(t, strings.HasPrefix(response.Status, "5"), "server error")
				}()
			}
		})
	}
}
