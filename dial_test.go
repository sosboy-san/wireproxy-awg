package wireproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/miekg/dns"
)

func TestTUNDialerDirectTCP4(t *testing.T) {
	tun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1420,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	directErr := errors.New("direct connection failed")
	for _, tc := range []struct {
		name, network, address string
		enabled, direct        bool
	}{
		{"default off", "tcp", "192.0.2.2:443", false, false},
		{"IPv4 TCP", "tcp", "192.0.2.2:443", true, true},
		{"explicit IPv4 TCP", "tcp4", "192.0.2.2:443", true, true},
		{"loopback", "tcp", "127.0.0.1:443", true, false},
		{"synthetic address", "tcp", "198.19.1.2:443", true, false},
		{"IPv4 UDP", "udp", "192.0.2.2:443", true, false},
		{"IPv6 TCP", "tcp", "[2001:db8::2]:443", true, false},
		{"mapped IPv6 literal", "tcp", "[::ffff:192.0.2.2]:443", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vt := &VirtualTun{Tnet: tnet}
			if tc.enabled {
				vt.DialDirectTCP4 = func(_ context.Context, ip netip.Addr, port string) (net.Conn, bool, error) {
					if ip.String() != "192.0.2.2" || port != "443" {
						t.Fatalf("unexpected resolved address %s:%s", ip, port)
					}
					return nil, true, directErr
				}
			}
			conn, err := newTUNDialer(vt).DialContext(ctx, tc.network, tc.address)
			if conn != nil {
				_ = conn.Close()
			}
			if errors.Is(err, directErr) != tc.direct {
				t.Fatalf("unexpected path for %s %s: %v", tc.network, tc.address, err)
			}
		})
	}
}

func TestTUNDialerPublicFallback(t *testing.T) {
	dnsFailure := errors.New("tunnel DNS offline")
	public := netip.MustParseAddr("93.184.215.14")
	for _, tc := range []struct {
		name, network, host                              string
		optIn, allowedDirect, wantLookup, wantConnection bool
	}{
		{"off", "tcp", "public.example", false, true, false, false},
		{"other name", "tcp", "internal.example", true, true, false, false},
		{"IPv6", "tcp6", "public.example", true, true, false, false},
		{"UDP", "udp", "public.example", true, true, false, false},
		{"matching AllowedIPs", "tcp", "public.example", true, false, true, false},
		{"public direct", "tcp", "public.example", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookedUp bool
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			vt := &VirtualTun{Conf: &DeviceConfig{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}}
			vt.DialDirectTCP4 = func(_ context.Context, ip netip.Addr, _ string) (net.Conn, bool, error) {
				if ip != public {
					t.Fatalf("ineligible fallback address %s reached the direct dialer", ip)
				}
				if tc.allowedDirect {
					return client, true, nil
				}
				return nil, false, nil
			}
			if tc.optIn {
				vt.PublicIPv4Fallback = func(host string) func(context.Context) ([]netip.Addr, error) {
					if host != "public.example" {
						return nil
					}
					return func(context.Context) ([]netip.Addr, error) {
						lookedUp = true
						return []netip.Addr{
							netip.MustParseAddr("192.168.3.29"),
							netip.MustParseAddr("198.18.1.10"),
							public,
						}, nil
					}
				}
			}
			dialer := newTUNDialer(vt)
			dialer.resolver.dialContext = func(context.Context, string, string) (net.Conn, error) {
				return nil, dnsFailure
			}
			// SOCKS5 resolves the hostname before dispatching the command.
			// Eligible names must reach the dialer even while tunnel DNS is down.
			_, ip, err := dialer.Resolve(context.Background(), tc.host)
			if tc.optIn && tc.host == "public.example" {
				if ip != nil || err != nil || lookedUp {
					t.Fatalf("SOCKS5 pre-resolution = %v, %v, public lookup=%v", ip, err, lookedUp)
				}
			} else if ip != nil || !errors.Is(err, dnsFailure) {
				t.Fatalf("SOCKS5 pre-resolution = %v, %v, want the tunnel DNS error", ip, err)
			}
			conn, err := dialer.DialContext(context.Background(), tc.network, tc.host+":443")
			if lookedUp != tc.wantLookup {
				t.Fatalf("public DNS lookup = %v, want %v", lookedUp, tc.wantLookup)
			}
			if tc.wantConnection {
				if conn != client || err != nil {
					t.Fatalf("public connection = %v, %v", conn, err)
				}
			} else if conn != nil || !errors.Is(err, dnsFailure) {
				t.Fatalf("expected original DNS failure, got %v, %v", conn, err)
			}
		})
	}
}

func TestTUNDialerPublicFallbackAfterTunnelConnectTimeout(t *testing.T) {
	tun, stack, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1420,
	)
	if err != nil {
		t.Fatal(err)
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		buf := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		for {
			if _, err := tun.Read(buf, sizes, 0); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = tun.Close()
		<-drained
	}()
	dnsAddr, stopDNS := startDNSServer(t, func(w dns.ResponseWriter, request *dns.Msg) {
		reply := new(dns.Msg).SetReply(request)
		reply.Answer = []dns.RR{aRecord("public.example.", "192.0.2.2")}
		_ = w.WriteMsg(reply)
	})
	defer stopDNS()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	internal := netip.MustParseAddr("192.0.2.2")
	public := netip.MustParseAddr("93.184.215.14")
	var destinations []netip.Addr
	vt := &VirtualTun{
		Tnet: stack,
		Conf: &DeviceConfig{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
		DialDirectTCP4: func(_ context.Context, ip netip.Addr, _ string) (net.Conn, bool, error) {
			destinations = append(destinations, ip)
			if ip == public {
				return client, true, nil
			}
			return nil, false, nil
		},
		PublicIPv4Fallback: func(string) func(context.Context) ([]netip.Addr, error) {
			return func(context.Context) ([]netip.Addr, error) { return []netip.Addr{public}, nil }
		},
	}
	dialer := newTUNDialer(vt)
	dialer.resolver.dialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dnsAddr)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "public.example:443")
	if err != nil || conn != client {
		t.Fatalf("public fallback after tunnel dial = %v, %v", conn, err)
	}
	if len(destinations) != 2 || destinations[0] != internal || destinations[1] != public {
		t.Fatalf("routing checks = %v, want internal then public", destinations)
	}
}
