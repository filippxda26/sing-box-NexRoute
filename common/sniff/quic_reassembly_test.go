package sniff_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ja3"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/stretchr/testify/require"
)

const (
	reassemblyInnerName = "inner.example"
	reassemblyOuterName = "outer.example"
)

// Use a local test ECH key, not a public server's live configuration.
func reassemblyECHConfig(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub := key.PublicKey().Bytes()
	contents := []byte{7, 0, 0x20} // config ID, DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pub)))
	contents = append(contents, pub...)
	contents = append(contents, 0, 4, 0, 1, 0, 1) // HKDF-SHA256, AES-128-GCM
	contents = append(contents, 0, byte(len(reassemblyOuterName)))
	contents = append(contents, reassemblyOuterName...)
	contents = append(contents, 0, 0) // extensions
	config := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

// Obtain real TLS handshake bytes from crypto/tls without opening a socket.
func reassemblyHello(t *testing.T, ech bool) ([]byte, string) {
	t.Helper()
	config := &tls.Config{
		ServerName:       reassemblyInnerName,
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h3"},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	expectedName := reassemblyInnerName
	if ech {
		config.EncryptedClientHelloConfigList = reassemblyECHConfig(t)
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		expectedName = reassemblyOuterName
	}
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: config})
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetTransportParameters([]byte{0x0f, 0x00})
	require.NoError(t, conn.Start(context.Background()))
	var hello []byte
	for event := conn.NextEvent(); event.Kind != tls.QUICNoEvent; event = conn.NextEvent() {
		if event.Kind == tls.QUICWriteData && event.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, event.Data...)
		}
	}
	require.NotEmpty(t, hello)

	// Validate the fixture before feeding it to the packet reassembler.
	record := binary.BigEndian.AppendUint16([]byte{0x16, 0x03, 0x03}, uint16(len(hello)))
	record = append(record, hello...)
	parsed, err := ja3.Compute(record)
	require.NoError(t, err)
	require.Equal(t, expectedName, parsed.ServerName)
	if ech {
		require.Contains(t, parsed.Extensions, uint16(0xfe0d))
		require.Contains(t, parsed.EllipticCurves, uint16(tls.X25519MLKEM768))
		require.Contains(t, parsed.Extensions, uint16(51)) // key_share
		require.Greater(t, len(hello), 1250)
	}
	return hello, expectedName
}

func reassemblyInitial(t *testing.T, hello []byte, start, end int, number byte, pad bool) []byte {
	t.Helper()
	require.Less(t, start, end)
	payload := appendQUICVarint([]byte{0x06}, uint64(start))
	payload = appendQUICVarint(payload, uint64(end-start))
	payload = append(payload, hello[start:end]...)
	if pad {
		// 35 bytes of header, PN and AEAD tag when the length varint is two bytes.
		require.LessOrEqual(t, len(payload), 1215)
		payload = append(payload, make([]byte, 1215-len(payload))...)
	}
	packet := sealQUICTestPacket(t, payload, number, false)
	if pad {
		require.Len(t, packet, 1250)
	}
	return packet
}

// A syntactically valid encrypted 0-RTT long-header packet, with a separate test
// traffic secret. The sniffer must not need the early-data keys to parse Initials.
func reassemblyEarly(t *testing.T) []byte {
	t.Helper()
	return sealQUICTestPacket(t, append([]byte{0x01}, make([]byte, 79)...), 1, true)
}

func verifyReassembly(t *testing.T, packets [][]byte, expectedName string) {
	t.Helper()
	var metadata adapter.InboundContext
	for i, packet := range packets {
		original := bytes.Clone(packet)
		err := sniff.PeekPacket(context.Background(), &metadata, packet, sniff.QUICClientHello)
		require.Equal(t, original, packet, "sniffing must not modify forwarded datagram %d", i)
		if i < len(packets)-1 {
			require.ErrorIs(t, err, sniff.ErrNeedMoreData, "datagram %d", i)
			require.Empty(t, metadata.Domain, "incomplete ClientHello")
		} else {
			require.NoError(t, err, "final datagram %d", i)
			require.Equal(t, expectedName, metadata.Domain)
			require.Equal(t, C.ProtocolQUIC, metadata.Protocol)
			require.Nil(t, metadata.SniffContext)
		}
	}
}

func TestQUICClientHelloReassembly(t *testing.T) {
	hello, name := reassemblyHello(t, false)
	mid := len(hello) / 2
	first := reassemblyInitial(t, hello, 0, mid, 1, true)
	last := reassemblyInitial(t, hello, mid, len(hello), 2, true)

	t.Run("single_initial", func(t *testing.T) {
		verifyReassembly(t, [][]byte{reassemblyInitial(t, hello, 0, len(hello), 1, true)}, name)
	})
	t.Run("ordered_fragments", func(t *testing.T) {
		verifyReassembly(t, [][]byte{first, last}, name)
	})
	t.Run("out_of_order_fragments", func(t *testing.T) {
		verifyReassembly(t, [][]byte{last, first}, name)
	})
	t.Run("overlapping_crypto_ranges", func(t *testing.T) {
		overlap := reassemblyInitial(t, hello, mid-10, len(hello), 2, true)
		verifyReassembly(t, [][]byte{first, overlap}, name)
	})
	t.Run("retransmitted_crypto_range", func(t *testing.T) {
		retransmit := reassemblyInitial(t, hello, 0, mid, 3, true)
		verifyReassembly(t, [][]byte{first, retransmit, last}, name)
	})
	t.Run("duplicate_datagram", func(t *testing.T) {
		verifyReassembly(t, [][]byte{first, first, last}, name)
	})
	t.Run("conflicting_overlap_rejected", func(t *testing.T) {
		var metadata adapter.InboundContext
		err := sniff.PeekPacket(context.Background(), &metadata, first, sniff.QUICClientHello)
		require.ErrorIs(t, err, sniff.ErrNeedMoreData)
		changed := bytes.Clone(hello)
		changed[mid-5] ^= 0xff
		conflict := reassemblyInitial(t, changed, mid-10, len(hello), 2, true)
		err = sniff.PeekPacket(context.Background(), &metadata, conflict, sniff.QUICClientHello)
		require.Error(t, err)
		require.NotErrorIs(t, err, sniff.ErrNeedMoreData)
		require.Empty(t, metadata.Domain)
		require.Nil(t, metadata.SniffContext)
	})
	t.Run("standalone_0rtt_is_not_initial", func(t *testing.T) {
		var metadata adapter.InboundContext
		err := sniff.PeekPacket(context.Background(), &metadata, reassemblyEarly(t), sniff.QUICClientHello)
		require.Error(t, err)
		require.NotErrorIs(t, err, sniff.ErrNeedMoreData)
		require.Empty(t, metadata.Domain)
		require.Nil(t, metadata.SniffContext)
	})
	t.Run("coalesced_initial_and_0rtt", func(t *testing.T) {
		initial := reassemblyInitial(t, hello, 0, len(hello), 1, true)
		datagram := append(bytes.Clone(initial), reassemblyEarly(t)...)
		verifyReassembly(t, [][]byte{datagram}, name)
	})
	t.Run("interleaved_0rtt_between_initials", func(t *testing.T) {
		verifyReassembly(t, [][]byte{first, reassemblyEarly(t), last}, name)
	})
}

func TestQUICClientHelloECHReassembly(t *testing.T) {
	hello, name := reassemblyHello(t, true)
	var packets [][]byte
	for start := 0; start < len(hello); start += 1000 {
		end := min(start+1000, len(hello))
		packets = append(packets, reassemblyInitial(t, hello, start, end, byte(len(packets)+1), true))
	}
	require.GreaterOrEqual(t, len(packets), 2)
	t.Logf("real ECH + X25519MLKEM768 ClientHello: %d bytes in %d Initials", len(hello), len(packets))
	t.Run("ordered", func(t *testing.T) {
		verifyReassembly(t, packets, name)
	})
	t.Run("out_of_order", func(t *testing.T) {
		reordered := append([][]byte(nil), packets...)
		reordered[0], reordered[1] = reordered[1], reordered[0]
		verifyReassembly(t, reordered, name)
	})
	t.Run("overlapping_retransmitted_fragments", func(t *testing.T) {
		overlap := reassemblyInitial(t, hello, 900, min(1900, len(hello)), 9, true)
		sequence := [][]byte{packets[0], packets[0], overlap}
		// If there are more than two fragments, continue beyond the overlap.
		for start := min(1900, len(hello)); start < len(hello); start += 1000 {
			sequence = append(sequence, reassemblyInitial(t, hello, start, min(start+1000, len(hello)), byte(len(sequence)+10), true))
		}
		verifyReassembly(t, sequence, name)
	})
	t.Run("interleaved_0rtt", func(t *testing.T) {
		sequence := append([][]byte{packets[0], reassemblyEarly(t)}, packets[1:]...)
		verifyReassembly(t, sequence, name)
	})
	t.Run("coalesced_final_initial_and_0rtt", func(t *testing.T) {
		combined := append([][]byte(nil), packets...)
		i := len(combined)-1
		combined[i] = append(bytes.Clone(combined[i]), reassemblyEarly(t)...)
		verifyReassembly(t, combined, name)
	})
}
