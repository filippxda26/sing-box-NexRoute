package route

import (
	"fmt"
	"io"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// replayPacketSource represents the first packet that arrived after sniffing.
type replayPacketSource struct {
	N.PacketConn
	read bool
}

func (c *replayPacketSource) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.read {
		return M.Socksaddr{}, io.EOF
	}
	c.read = true
	_, err := buffer.Write([]byte("live"))
	return M.ParseSocksaddr("192.0.2.100:443"), err
}

func (c *replayPacketSource) Close() error { return nil }

func TestReplaySniffedPacketsOrder(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("%d_cached_packets", count), func(t *testing.T) {
			var packets []*N.PacketBuffer
			for i := 0; i < count; i++ {
				packet := N.NewPacketBuffer()
				packet.Buffer = buf.NewPacket()
				_, err := packet.Buffer.Write([]byte(fmt.Sprintf("initial-%d", i+1)))
				require.NoError(t, err)
				packet.Destination = M.ParseSocksaddr(fmt.Sprintf("192.0.2.%d:443", i+1))
				packets = append(packets, packet)
			}
			source := &replayPacketSource{}
			conn := replaySniffedPackets(source, packets)
			t.Cleanup(func() { _ = conn.Close() })

			var actualPayloads []string
			var actualDestinations []string
			var expectedPayloads []string
			var expectedDestinations []string
			for i := 0; i < count; i++ {
				expectedPayloads = append(expectedPayloads, fmt.Sprintf("initial-%d", i+1))
				expectedDestinations = append(expectedDestinations, fmt.Sprintf("192.0.2.%d:443", i+1))
			}
			expectedPayloads = append(expectedPayloads, "live")
			expectedDestinations = append(expectedDestinations, "192.0.2.100:443")
			for i := 0; i <= count; i++ {
				buffer := buf.NewPacket()
				destination, err := conn.ReadPacket(buffer)
				payload := string(buffer.Bytes())
				buffer.Release()
				require.NoError(t, err)
				actualPayloads = append(actualPayloads, payload)
				actualDestinations = append(actualDestinations, destination.String())
			}
			require.Equal(t, expectedPayloads, actualPayloads, "sniffed datagrams must retain arrival order")
			require.Equal(t, expectedDestinations, actualDestinations, "destinations must retain arrival order")
			buffer := buf.NewPacket()
			_, err := conn.ReadPacket(buffer)
			buffer.Release()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
