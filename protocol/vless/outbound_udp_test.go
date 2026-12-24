package vless

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type udpRoundTripHandler struct {
	destination M.Socksaddr
	packets     [][]byte
	done        chan error
}

func (h *udpRoundTripHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = conn.Close()
	h.done <- fmt.Errorf("unexpected TCP connection for UDP test")
}

func (h *udpRoundTripHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	err := h.echo(conn, destination)
	h.done <- err
	if err != nil {
		_ = conn.Close()
	}
}

func (h *udpRoundTripHandler) echo(conn N.PacketConn, destination M.Socksaddr) error {
	if destination.Unwrap() != h.destination.Unwrap() {
		return fmt.Errorf("server destination: got %v, want %v", destination, h.destination)
	}
	packetConn, ok := conn.(net.PacketConn)
	if !ok {
		return fmt.Errorf("server packet connection %T lacks net.PacketConn", conn)
	}
	buffer := make([]byte, 4096)
	for i, expected := range h.packets {
		n, addr, err := packetConn.ReadFrom(buffer)
		if err != nil {
			return fmt.Errorf("server read datagram %d: %w", i, err)
		}
		if M.SocksaddrFromNet(addr).Unwrap() != h.destination.Unwrap() {
			return fmt.Errorf("server datagram %d destination: got %v, want %v", i, addr, h.destination)
		}
		if !bytes.Equal(buffer[:n], expected) {
			return fmt.Errorf("server datagram %d differs: got %d bytes, want %d", i, n, len(expected))
		}
		// Make the return datagram distinct, so both directions are checked.
		reply := bytes.Clone(buffer[:n])
		reply[0] ^= 0xff
		n, err = packetConn.WriteTo(reply, addr)
		if err != nil {
			return fmt.Errorf("server write datagram %d: %w", i, err)
		}
		if n != len(reply) {
			return fmt.Errorf("server short write %d: got %d, want %d", i, n, len(reply))
		}
	}
	return nil
}

// Test the actual VLESS outbound and the repository's VLESS server/Mux decoder.
// All connections are local: destination IPs are metadata, no real UDP traffic
// leaves the test. This does not cover REALITY, Vision or a remote Xray server.
func TestVLESSUDPDatagramRoundTrip(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	plain := ""
	explicitXUDP := "xudp"
	for _, encoding := range []struct {
		name  string
		value *string
	}{
		{"default_xudp", nil},
		{"explicit_xudp", &explicitXUDP},
		{"plain_udp", &plain},
	} {
		for _, address := range []struct {
			name  string
			value string
		}{
			{"ipv4", "192.0.2.1:443"},
			{"ipv6", "[2001:db8::1]:443"},
		} {
			for _, burst := range []bool{false, true} {
				mode := "sequential"
				if burst {
					mode = "burst"
				}
				t.Run(encoding.name+"/"+address.name+"/"+mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					destination := M.ParseSocksaddr(address.value)
					var packets [][]byte
					for i, size := range []int{1200, 1250, 1250, 1280, 1450, 32, 1472, 1200} {
						data := make([]byte, size)
						for j := range data {
							data[j] = byte(i*37 + j*13)
						}
						packets = append(packets, data)
					}

					handler := &udpRoundTripHandler{
						destination: destination,
						packets:     packets,
						done:        make(chan error, 1),
					}
					logger := log.NewNOPFactory().Logger()
					service := vless.NewService[string](logger, handler)
					service.UpdateUsers([]string{"test"}, []string{uuid}, []string{""})

					listener, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					defer listener.Close()
					serverDone := make(chan struct{})
					go func() {
						defer close(serverDone)
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
						_ = service.NewConnection(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
					}()

					out, err := NewOutbound(ctx, nil, logger, "udp-test", option.VLESSOutboundOptions{
						ServerOptions: option.ServerOptions{
							Server:     "127.0.0.1",
							ServerPort: uint16(listener.Addr().(*net.TCPAddr).Port),
						},
						UUID:           uuid,
						PacketEncoding: encoding.value,
					})
					require.NoError(t, err)
					require.Equal(t, encoding.value == nil || *encoding.value == "xudp", out.(*Outbound).xudp)
					client, err := out.ListenPacket(ctx, destination)
					require.NoError(t, err)
					defer client.Close()
					require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))

					send := func(i int) error {
						n, err := client.WriteTo(packets[i], destination.UDPAddr())
						if err != nil {
							return fmt.Errorf("client write datagram %d: %w", i, err)
						}
						if n != len(packets[i]) {
							return fmt.Errorf("client short write %d: got %d, want %d", i, n, len(packets[i]))
						}
						return nil
					}
					writeDone := make(chan error, 1)
					if burst {
						go func() {
							for i := range packets {
								if err := send(i); err != nil {
									writeDone <- err
									return
								}
							}
							writeDone <- nil
						}()
					}
					buffer := make([]byte, 4096)
					for i, payload := range packets {
						if !burst {
							require.NoError(t, send(i))
						}
						n, addr, err := client.ReadFrom(buffer)
						require.NoError(t, err, "client read datagram %d", i)
						require.Equal(t, destination.Unwrap(), M.SocksaddrFromNet(addr).Unwrap())
						expected := bytes.Clone(payload)
						expected[0] ^= 0xff
						require.Equal(t, len(expected), n, "client datagram %d length", i)
						require.Equal(t, expected, buffer[:n], "client datagram %d payload", i)
					}
					if burst {
						select {
						case err := <-writeDone:
							require.NoError(t, err)
						case <-ctx.Done():
							t.Fatal("client writer did not finish")
						}
					}
					select {
					case err := <-handler.done:
						require.NoError(t, err)
					case <-ctx.Done():
						t.Fatal("server handler did not finish")
					}
					require.NoError(t, client.Close())
					select {
					case <-serverDone:
					case <-ctx.Done():
						t.Fatal("server connection did not finish")
					}
				})
			}
		}
	}
}
