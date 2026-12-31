package protocol

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestStreamHeaderRoundTrip(t *testing.T) {
	h := StreamHeader{
		Protocol:  ProtoRawTCP,
		Flags:     FlagRouteMode,
		RequestID: 123456789,
		ClientID:  7,
		ServiceID: 42,
	}
	h.SetSource(netip.MustParseAddrPort("198.18.0.2:51000"))
	h.SetDest(netip.MustParseAddrPort("192.168.1.10:22"))
	buf, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(buf) != HeaderSize {
		t.Fatalf("header size = %d", len(buf))
	}
	got, err := DecodeHeader(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsRouteMode() || got.RequestID != h.RequestID || got.ClientID != 7 || got.ServiceID != 42 {
		t.Fatalf("fields mismatch: %+v", got)
	}
	if got.SourceAddr().String() != "198.18.0.2" || got.SrcPort != 51000 {
		t.Fatalf("source mismatch: %s:%d", got.SourceAddr(), got.SrcPort)
	}
	if got.DestAddr().String() != "192.168.1.10" || got.DstPort != 22 {
		t.Fatalf("dest mismatch: %s:%d", got.DestAddr(), got.DstPort)
	}
	buf[20] ^= 0xff
	if _, err := DecodeHeader(buf[:]); err == nil {
		t.Fatal("expected CRC32 error on tampered header")
	}
}

func TestAckRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := WriteAck(&b, 0); err != nil {
		t.Fatal(err)
	}
	if code, err := ReadAck(&b); err != nil || code != 0 {
		t.Fatalf("ok ack: code=%d err=%v", code, err)
	}
	if err := WriteAck(&b, ErrRouteNotAllowed); err != nil {
		t.Fatal(err)
	}
	if code, err := ReadAck(&b); err != nil || code != ErrRouteNotAllowed {
		t.Fatalf("err ack: code=%d err=%v", code, err)
	}
}

func TestControlMessageRoundTrip(t *testing.T) {
	var b bytes.Buffer
	want := Message{Type: "VISITOR_HELLO_ACK", ClientID: 3, Routes: []Route{{RouteID: 9, CIDR: "192.168.1.0/24", PortPolicy: "all"}}}
	if err := WriteMessage(&b, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadMessage(&b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || len(got.Routes) != 1 || got.Routes[0].RouteID != 9 {
		t.Fatalf("control msg mismatch: %+v", got)
	}
}

func TestFileTransferHeaderAndControlFields(t *testing.T) {
	h := StreamHeader{Protocol: ProtoFileTransfer, Flags: FlagFileTransfer, RequestID: 77, ClientID: 5}
	buf, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHeader(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsFileTransfer() || got.IsRouteMode() || got.Protocol != ProtoFileTransfer || got.ClientID != 5 {
		t.Fatalf("file transfer header mismatch: %+v", got)
	}
	var b bytes.Buffer
	want := Message{Type: "FILE_OFFER", TransferID: "t-1", FileName: "a.bin", FileSize: 123, SHA256: "abc", SavedPath: "/tmp/a.bin"}
	if err := WriteMessage(&b, want); err != nil {
		t.Fatal(err)
	}
	msg, err := ReadMessage(&b)
	if err != nil {
		t.Fatal(err)
	}
	if msg.TransferID != want.TransferID || msg.FileName != want.FileName || msg.FileSize != want.FileSize || msg.SHA256 != want.SHA256 || msg.SavedPath != want.SavedPath {
		t.Fatalf("file transfer message mismatch: %+v", msg)
	}
	if ErrorMessage(ErrFileChecksum) == "internal error" || ErrorMessage(ErrFileTooLarge) == "internal error" {
		t.Fatal("file transfer error messages not mapped")
	}
}

func TestHostIDAndAgentToken(t *testing.T) {
	id, err := NewHostID()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidHostID(id) {
		t.Fatalf("generated host id invalid: %q", id)
	}
	// Normalization accepts lowercase, missing prefix and missing dashes.
	raw := strings.ToLower(strings.TrimPrefix(id, "HOST-"))
	raw = strings.ReplaceAll(raw, "-", "")
	got, err := NormalizeHostID(raw)
	if err != nil || got != id {
		t.Fatalf("normalize %q = %q err=%v, want %q", raw, got, err, id)
	}
	if _, err := NormalizeHostID("HOST-1234"); err == nil {
		t.Fatal("short host id accepted")
	}
	if _, err := NormalizeHostID("HOST-ZZZZ-ZZZZ-ZZZZ-ZZZZ"); err == nil {
		t.Fatal("non-hex host id accepted")
	}
	if _, err := NormalizeHostID(""); err == nil {
		t.Fatal("empty host id accepted")
	}

	tok, err := NewAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "tkn_") || len(tok) != len("tkn_")+32 {
		t.Fatalf("unexpected generated token: %q", tok)
	}
}

func TestP2PProtocolExtensions(t *testing.T) {
	h := StreamHeader{
		Protocol:  ProtoFileTransfer,
		Flags:     FlagFileTransfer | FlagP2P,
		RequestID: 99,
		ClientID:  3,
	}
	if !h.IsFileTransfer() || !h.IsP2P() || h.IsRouteMode() {
		t.Fatalf("p2p header flags mismatch: %+v", h)
	}
	buf, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHeader(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsP2P() || got.Flags != FlagFileTransfer|FlagP2P {
		t.Fatalf("p2p flag not preserved: %+v", got)
	}
	want := Message{
		Type: "P2P_RESPONSE", RequestID: 7, P2PVersion: P2PProtocolVersion,
		P2PEndpoints: []string{"192.168.1.2:5000"}, P2PCertFP: "abcd",
		P2PSessionID: "sid", P2PTicket: "tkt", P2PPurpose: P2PPurposeFileTransfer,
		P2PExpiresAtMs: 1234, P2PTransport: "p2p", P2PReason: "ok",
	}
	var b bytes.Buffer
	if err := WriteMessage(&b, want); err != nil {
		t.Fatal(err)
	}
	msg, err := ReadMessage(&b)
	if err != nil {
		t.Fatal(err)
	}
	if msg.P2PVersion != want.P2PVersion || len(msg.P2PEndpoints) != 1 || msg.P2PCertFP != want.P2PCertFP ||
		msg.P2PSessionID != want.P2PSessionID || msg.P2PTicket != want.P2PTicket ||
		msg.P2PExpiresAtMs != want.P2PExpiresAtMs || msg.P2PTransport != want.P2PTransport {
		t.Fatalf("p2p message mismatch: %+v", msg)
	}
	for _, code := range []uint32{ErrP2PUnavailable, ErrP2PHandshake, ErrP2PExpired} {
		if ErrorMessage(code) == "internal error" {
			t.Fatalf("p2p error code %d not mapped", code)
		}
	}
}
