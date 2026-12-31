// Package protocol defines the 64-byte StreamHeader, control-plane messages and error codes.
package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/netip"
)

const (
	Magic           uint32 = 0x54554E4C // "TUNL"
	Version         uint8  = 1
	HeaderSize             = 64
	ErrFrameSize           = 8
	MaxControlFrame        = 1 << 20 // 1 MiB
)

type Protocol uint8

const (
	ProtoHTTP            Protocol = 1
	ProtoSSH             Protocol = 2
	ProtoReservedFTP     Protocol = 3 // reserved, FTP not supported in this release
	ProtoVNC             Protocol = 4
	ProtoRawTCP          Protocol = 5
	ProtoReservedFTPData Protocol = 6
	ProtoFileTransfer    Protocol = 7 // visitor -> agent file push (not FTP)
)

type Flags uint8

const (
	FlagIPv6         Flags = 0x01
	FlagSrcChecked   Flags = 0x02
	FlagRouteMode    Flags = 0x04 // host traffic proxy / CIDR route mode
	FlagFileTransfer Flags = 0x08 // visitor -> agent file push
	FlagP2P          Flags = 0x10 // direct visitor -> agent P2P session (phase 1: with FlagFileTransfer)
)

// P2P direct-connect protocol constants.
const (
	P2PProtocolVersion     = 1
	P2PALPN                = "tunnel-fly-p2p/1"
	P2PPurposeFileTransfer = "file_transfer"
	P2PMaxCandidates       = 8
)

// Error codes shared by control plane and error frames.
const (
	ErrAuthFailed       uint32 = 1001
	ErrSessionExpired   uint32 = 1002
	ErrTokenInvalid     uint32 = 2001
	ErrClientOffline    uint32 = 2002
	ErrServiceDisabled  uint32 = 3001
	ErrTargetNotAllowed uint32 = 3002
	ErrProtoMismatch    uint32 = 3003
	ErrSourceBlocked    uint32 = 3004
	ErrQuotaExceeded    uint32 = 3005
	ErrBandwidthLimit   uint32 = 3006
	ErrRouteNotAllowed  uint32 = 3007
	ErrRouteConflict    uint32 = 3008
	ErrDialFailed       uint32 = 4001
	ErrFileDisabled     uint32 = 5001
	ErrFileNameInvalid  uint32 = 5002
	ErrFileTooLarge     uint32 = 5003
	ErrFileChecksum     uint32 = 5004
	ErrFileIO           uint32 = 5005
	ErrFileCancelled    uint32 = 5006
	ErrP2PUnavailable   uint32 = 6001
	ErrP2PHandshake     uint32 = 6002
	ErrP2PExpired       uint32 = 6003
	ErrInternal         uint32 = 9001
)

func ErrorMessage(code uint32) string {
	switch code {
	case ErrAuthFailed:
		return "invalid username or password"
	case ErrSessionExpired:
		return "session expired"
	case ErrTokenInvalid:
		return "token invalid, expired or unauthorized"
	case ErrClientOffline:
		return "target client offline"
	case ErrServiceDisabled:
		return "service disabled or not found"
	case ErrTargetNotAllowed:
		return "target not in exposed whitelist"
	case ErrProtoMismatch:
		return "protocol mismatch"
	case ErrSourceBlocked:
		return "source IP blocked by ACL"
	case ErrQuotaExceeded:
		return "concurrency or rate limit exceeded"
	case ErrBandwidthLimit:
		return "bandwidth quota exceeded"
	case ErrRouteNotAllowed:
		return "target not in allowed route CIDR/port"
	case ErrRouteConflict:
		return "visitor route conflicts with local network"
	case ErrDialFailed:
		return "local target unreachable"
	case ErrFileDisabled:
		return "file transfer disabled on controlled end"
	case ErrFileNameInvalid:
		return "invalid file name"
	case ErrFileTooLarge:
		return "file exceeds size limit"
	case ErrFileChecksum:
		return "file checksum mismatch"
	case ErrFileIO:
		return "file read/write failed"
	case ErrFileCancelled:
		return "file transfer cancelled"
	case ErrP2PUnavailable:
		return "p2p direct connection unavailable"
	case ErrP2PHandshake:
		return "p2p handshake failed"
	case ErrP2PExpired:
		return "p2p session expired"
	default:
		return "internal error"
	}
}

// StreamHeader is the fixed 64-byte big-endian first frame of every business stream.
type StreamHeader struct {
	Magic     uint32
	Version   uint8
	Protocol  Protocol
	Flags     Flags
	Reserved  uint8
	RequestID uint64
	SrcIP     [16]byte
	SrcPort   uint16
	DstIP     [16]byte
	DstPort   uint16
	ClientID  uint32
	ServiceID uint32 // services.id when RouteMode=0, client_routes.id when RouteMode=1
	CRC32     uint32
}

func (h *StreamHeader) IsRouteMode() bool { return h.Flags&FlagRouteMode != 0 }

func (h *StreamHeader) IsFileTransfer() bool { return h.Flags&FlagFileTransfer != 0 }

func (h *StreamHeader) IsP2P() bool { return h.Flags&FlagP2P != 0 }

func (h *StreamHeader) SourceAddr() netip.Addr {
	return netip.AddrFrom16(h.SrcIP).Unmap()
}

func (h *StreamHeader) DestAddr() netip.Addr {
	return netip.AddrFrom16(h.DstIP).Unmap()
}

func (h *StreamHeader) SetSource(a netip.AddrPort) {
	h.SrcIP, h.SrcPort = AddrTo16(a.Addr()), a.Port()
	if a.Addr().Is6() {
		h.Flags |= FlagIPv6
	}
}

func (h *StreamHeader) SetDest(a netip.AddrPort) {
	h.DstIP, h.DstPort = AddrTo16(a.Addr()), a.Port()
	if a.Addr().Is6() {
		h.Flags |= FlagIPv6
	}
}

func AddrTo16(a netip.Addr) [16]byte {
	if !a.IsValid() {
		return [16]byte{}
	}
	if a.Is4() {
		return a.As16()
	}
	return a.As16()
}

func (h *StreamHeader) Encode() ([HeaderSize]byte, error) {
	var buf [HeaderSize]byte
	h.Magic = Magic
	h.Version = Version
	// Write fields 0..59 then compute CRC over them.
	binary.BigEndian.PutUint32(buf[0:4], h.Magic)
	buf[4] = h.Version
	buf[5] = uint8(h.Protocol)
	buf[6] = uint8(h.Flags)
	buf[7] = h.Reserved
	binary.BigEndian.PutUint64(buf[8:16], h.RequestID)
	copy(buf[16:32], h.SrcIP[:])
	binary.BigEndian.PutUint16(buf[32:34], h.SrcPort)
	copy(buf[34:50], h.DstIP[:])
	binary.BigEndian.PutUint16(buf[50:52], h.DstPort)
	binary.BigEndian.PutUint32(buf[52:56], h.ClientID)
	binary.BigEndian.PutUint32(buf[56:60], h.ServiceID)
	binary.BigEndian.PutUint32(buf[60:64], crc32.ChecksumIEEE(buf[:60]))
	return buf, nil
}

func (h *StreamHeader) WriteHeader(w io.Writer) error {
	buf, err := h.Encode()
	if err != nil {
		return err
	}
	_, err = w.Write(buf[:])
	return err
}

func DecodeHeader(b []byte) (*StreamHeader, error) {
	if len(b) < HeaderSize {
		return nil, fmt.Errorf("short stream header: %d", len(b))
	}
	if crc32.ChecksumIEEE(b[:60]) != binary.BigEndian.Uint32(b[60:64]) {
		return nil, errors.New("stream header CRC32 mismatch")
	}
	h := &StreamHeader{
		Magic:     binary.BigEndian.Uint32(b[0:4]),
		Version:   b[4],
		Protocol:  Protocol(b[5]),
		Flags:     Flags(b[6]),
		Reserved:  b[7],
		RequestID: binary.BigEndian.Uint64(b[8:16]),
		SrcPort:   binary.BigEndian.Uint16(b[32:34]),
		DstPort:   binary.BigEndian.Uint16(b[50:52]),
		ClientID:  binary.BigEndian.Uint32(b[52:56]),
		ServiceID: binary.BigEndian.Uint32(b[56:60]),
		CRC32:     binary.BigEndian.Uint32(b[60:64]),
	}
	copy(h.SrcIP[:], b[16:32])
	copy(h.DstIP[:], b[34:50])
	if h.Magic != Magic {
		return nil, fmt.Errorf("bad stream header magic: %#x", h.Magic)
	}
	if h.Version != Version {
		return nil, fmt.Errorf("unsupported stream header version: %d", h.Version)
	}
	return h, nil
}

func ReadHeader(r io.Reader) (*StreamHeader, error) {
	var buf [HeaderSize]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return nil, err
	}
	return DecodeHeader(buf[:])
}

var errFrameMagic = []byte("ERR!")

// WriteAck writes a 1-byte 0x00 success ack, or an 8-byte ERR! frame on failure.
func WriteAck(w io.Writer, code uint32) error {
	if code == 0 {
		_, err := w.Write([]byte{0x00})
		return err
	}
	return WriteErrorFrame(w, code)
}

// ReadAck reads the 1-byte/8-byte ack written after a StreamHeader.
func ReadAck(r io.Reader) (uint32, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	if b[0] == 0x00 {
		return 0, nil
	}
	if b[0] != 'E' {
		return 0, fmt.Errorf("unexpected ack byte: %#x", b[0])
	}
	var rest [ErrFrameSize - 1]byte
	if _, err := io.ReadFull(r, rest[:]); err != nil {
		return 0, err
	}
	if !bytes.Equal(rest[:3], errFrameMagic[1:]) {
		return 0, errors.New("invalid error frame magic")
	}
	return binary.BigEndian.Uint32(rest[3:7]), nil
}

func WriteErrorFrame(w io.Writer, code uint32) error {
	var buf [ErrFrameSize]byte
	copy(buf[0:4], errFrameMagic)
	binary.BigEndian.PutUint32(buf[4:8], code)
	_, err := w.Write(buf[:])
	return err
}

func ReadErrorFrame(r io.Reader) (uint32, error) {
	var buf [ErrFrameSize]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	if !bytes.Equal(buf[0:4], errFrameMagic) {
		return 0, errors.New("invalid error frame")
	}
	return binary.BigEndian.Uint32(buf[4:8]), nil
}

// Control messages: 4-byte big-endian length + UTF-8 JSON.
type Message struct {
	Type string `json:"type"`
	// Common fields
	ClientID            uint32    `json:"client_id,omitempty"`
	ServerVersion       string    `json:"server_version,omitempty"`
	HeartbeatIntervalMs int64     `json:"heartbeat_interval_ms,omitempty"`
	PublicHost          string    `json:"public_host,omitempty"`
	TimestampMs         int64     `json:"timestamp_ms,omitempty"`
	Version             int64     `json:"version,omitempty"`
	Code                uint32    `json:"code,omitempty"`
	Message             string    `json:"message,omitempty"`
	Services            []Service `json:"services,omitempty"`
	Results             []Result  `json:"results,omitempty"`
	Routes              []Route   `json:"routes,omitempty"`
	Rules               []Rule    `json:"rules,omitempty"`
	TokenHash           string    `json:"token_hash,omitempty"`
	TunMTU              int       `json:"tun_mtu,omitempty"`
	ClientVersion       string    `json:"client_version,omitempty"`
	RouteVersion        int64     `json:"route_version,omitempty"`
	RequestID           uint64    `json:"request_id,omitempty"`
	BytesIn             int64     `json:"bytes_in,omitempty"`
	BytesOut            int64     `json:"bytes_out,omitempty"`
	DurationMs          int64     `json:"duration_ms,omitempty"`
	ErrCode             uint32    `json:"err_code,omitempty"`
	// File transfer control frames (FILE_OFFER / FILE_ACCEPT / FILE_REJECT /
	// FILE_COMPLETE / FILE_RESULT).
	TransferID string `json:"transfer_id,omitempty"`
	FileName   string `json:"file_name,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	SavedPath  string `json:"saved_path,omitempty"`
	// P2P direct-connect signaling and result frames (P2P_REGISTER /
	// P2P_PREPARE / P2P_PREPARE_ACK / P2P_REQUEST / P2P_RESPONSE /
	// P2P_BIND / P2P_BIND_ACK / P2P_RESULT).
	P2PVersion     int      `json:"p2p_version,omitempty"`
	P2PEndpoints   []string `json:"p2p_endpoints,omitempty"`
	P2PCertFP      string   `json:"p2p_cert_fp,omitempty"`
	P2PSessionID   string   `json:"p2p_session_id,omitempty"`
	P2PTicket      string   `json:"p2p_ticket,omitempty"`
	P2PPurpose     string   `json:"p2p_purpose,omitempty"`
	P2PExpiresAtMs int64    `json:"p2p_expires_at_ms,omitempty"`
	P2PTransport   string   `json:"p2p_transport,omitempty"`
	P2PReason      string   `json:"p2p_reason,omitempty"`
}

type Service struct {
	Name              string   `json:"name" yaml:"name"`
	Protocol          string   `json:"protocol" yaml:"protocol"`
	LocalIP           string   `json:"local_ip" yaml:"local_ip"`
	LocalPort         int      `json:"local_port" yaml:"local_port"`
	DesiredPublicPort int      `json:"desired_public_port,omitempty" yaml:"desired_public_port,omitempty"`
	AllowedCIDRs      []string `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	Enabled           bool     `json:"enabled" yaml:"enabled"`
}

type Route struct {
	RouteID    uint32 `json:"route_id,omitempty" yaml:"route_id,omitempty"`
	Name       string `json:"name" yaml:"name"`
	CIDR       string `json:"cidr" yaml:"cidr"`
	PortPolicy string `json:"port_policy" yaml:"port_policy"` // all | allow | deny
	Ports      string `json:"ports,omitempty" yaml:"ports,omitempty"`
	Enabled    bool   `json:"enabled" yaml:"enabled"`
}

type Result struct {
	Name       string `json:"name" yaml:"name"`
	ServiceID  uint32 `json:"service_id,omitempty" yaml:"service_id,omitempty"`
	RouteID    uint32 `json:"route_id,omitempty" yaml:"route_id,omitempty"`
	PublicPort int    `json:"public_port,omitempty" yaml:"public_port,omitempty"`
	Error      string `json:"error,omitempty" yaml:"error,omitempty"`
}

type Rule struct {
	ServiceID uint32 `json:"service_id,omitempty" yaml:"service_id,omitempty"`
	RouteID   uint32 `json:"route_id,omitempty" yaml:"route_id,omitempty"`
	Action    string `json:"action" yaml:"action"`
}

func WriteMessage(w io.Writer, msg Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(b) > MaxControlFrame {
		return fmt.Errorf("control frame too large: %d", len(b))
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func ReadMessage(r io.Reader) (Message, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return Message{}, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxControlFrame {
		return Message{}, fmt.Errorf("invalid control frame length: %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return Message{}, err
	}
	var msg Message
	if err := json.Unmarshal(b, &msg); err != nil {
		return Message{}, err
	}
	return msg, nil
}

func NewRequestID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
