package visitor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"tunnel-client/internal/forward"
)

// tunStack bridges an OS TUN device to a gVisor user-space TCP stack.
// ICMP is intentionally not registered so the stack never sends fake Echo replies.
type tunStack struct {
	dev   tun.Device
	ep    *channel.Endpoint
	stack *stack.Stack
	stop  chan struct{}
	wg    sync.WaitGroup
}

type tcpHandler func(src, dst netip.AddrPort) (net.Conn, error)

func newTUNStack(cfg *Config, handler tcpHandler, logger *slog.Logger) (*tunStack, error) {
	if err := ensureWintunDLL(); err != nil {
		return nil, fmt.Errorf("prepare WinTUN: %w", err)
	}
	dev, err := tun.CreateTUN(cfg.TunName, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN %q: %w", cfg.TunName, wintunLoadHint(err))
	}
	if err := configureTUNInterface(cfg.TunName, cfg.VirtualIP, cfg.MTU); err != nil {
		_ = dev.Close()
		return nil, err
	}
	return newTUNStackWithDevice(dev, cfg, handler, logger)
}

// newTUNStackWithDevice builds the netstack on an existing TUN device, allowing
// tests to inject a synthetic device without OS privileges.
func newTUNStackWithDevice(dev tun.Device, cfg *Config, handler tcpHandler, logger *slog.Logger) (*tunStack, error) {
	ep := channel.New(1024, uint32(cfg.MTU), "")
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: true}),
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		// TUN packets may legitimately use the host's own virtual IP as source.
		HandleLocal: false,
	})
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	const nicID = tcpip.NICID(1)
	if err := s.CreateNIC(nicID, ep); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("create netstack NIC: %v", err)
	}
	if err := s.SetNICMTU(nicID, uint32(cfg.MTU)); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("set netstack MTU: %v", err)
	}
	localPrefix, err := netip.ParsePrefix(cfg.VirtualIP)
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("invalid virtual_ip: %w", err)
	}
	if localPrefix.Addr().Is4() {
		addr := tcpip.AddrFrom4(localPrefix.Addr().As4())
		if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: addr.WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("add netstack address: %v", err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	// Promiscuous mode lets the IPv4 layer deliver frames whose destination is
	// an arbitrary remote IP (the TUN's split routes) to the TCP forwarder.
	_ = s.SetPromiscuousMode(nicID, true)

	fwd := tcp.NewForwarder(s, 0, cfg.MaxStreams, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		src := netip.AddrPortFrom(addrFromTCPIP(id.RemoteAddress), id.RemotePort)
		dst := netip.AddrPortFrom(addrFromTCPIP(id.LocalAddress), id.LocalPort)
		logger.Debug("TUN TCP SYN", "src", src, "dst", dst)
		tunnelConn, err := handler(src, dst)
		if err != nil {
			logger.Debug("reject TUN TCP connection", "src", src, "dst", dst, "err", err)
			req.Complete(true)
			return
		}
		// Register the destination as a local /32 so the stack can pick a source
		// address for the SYN-ACK. With promiscuous mode this is safe for any
		// remote IP of the split routes.
		if id.LocalAddress.Len() == 4 {
			_ = s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: id.LocalAddress.WithPrefix(),
			}, stack.AddressProperties{})
		}
		wq := &waiter.Queue{}
		ep, tcpErr := req.CreateEndpoint(wq)
		if tcpErr != nil {
			logger.Debug("complete TUN handshake failed", "dst", dst, "err", tcpErr)
			req.Complete(true)
			_ = tunnelConn.Close()
			return
		}
		req.Complete(false)
		appConn := gonet.NewTCPConn(wq, ep)
		go func() {
			defer appConn.Close()
			defer tunnelConn.Close()
			forward.Relay(appConn, tunnelConn, forward.IdleTimeout("raw_tcp", dst.Port()))
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	ts := &tunStack{
		dev:   dev,
		ep:    ep,
		stack: s,
		stop:  make(chan struct{}),
	}
	ts.wg.Add(2)
	go ts.readFromTUN()
	go ts.writeToTUN()
	return ts, nil
}

func addrFromTCPIP(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func (ts *tunStack) readFromTUN() {
	defer ts.wg.Done()
	bufs := make([][]byte, ts.dev.BatchSize())
	sizes := make([]int, len(bufs))
	const offset = 4 // reserve room for header padding
	for i := range bufs {
		bufs[i] = make([]byte, ts.cfgMTU()+offset+128)
	}
	for {
		n, err := ts.dev.Read(bufs, sizes, offset)
		if err != nil {
			select {
			case <-ts.stop:
				return
			default:
			}
			return
		}
		for i := 0; i < n; i++ {
			data := bufs[i][offset : offset+sizes[i]]
			if len(data) < 20 {
				continue
			}
			var proto tcpip.NetworkProtocolNumber
			switch data[0] >> 4 {
			case 4:
				proto = ipv4.ProtocolNumber
			case 6:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(append([]byte(nil), data...)),
			})
			ts.ep.InjectInbound(proto, pkt)
		}
	}
}

func (ts *tunStack) cfgMTU() int {
	mtu, err := ts.dev.MTU()
	if err != nil || mtu <= 0 {
		return 1500
	}
	return mtu
}

func (ts *tunStack) writeToTUN() {
	defer ts.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ts.stop
		cancel()
	}()
	for {
		pkt := ts.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		data := pkt.ToView().AsSlice()
		if len(data) > 0 {
			_, err := ts.dev.Write([][]byte{data}, 0)
			if err != nil && !errors.Is(err, context.Canceled) {
				select {
				case <-ts.stop:
				default:
				}
			}
		}
		pkt.DecRef()
	}
}

// Endpoint returns the channel endpoint bridging the TUN device and netstack.
func (ts *tunStack) Endpoint() *channel.Endpoint { return ts.ep }

func (ts *tunStack) Close() {
	select {
	case <-ts.stop:
		return
	default:
		close(ts.stop)
	}
	_ = ts.dev.Close()
	ts.ep.Close()
	ts.wg.Wait()
}
