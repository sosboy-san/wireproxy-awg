package wireproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Untranslated FakeDNS destinations and loopback stay on the existing tunnel path.
var syntheticIPv4 = netip.MustParsePrefix("198.18.0.0/15")

var nonPublicFallbackIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	syntheticIPv4,
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

const fallbackPhaseTimeout = 3 * time.Second

// tunDialer dials through the tunnel netstack, resolving hostnames with the
// TUN resolver (search domains, IPv4 preference). SOCKS5, SOCKS4/4a and the
// HTTP proxy all share one dialer so resolution behavior is identical on
// every path and no dial site duplicates the resolution logic.
type tunDialer struct {
	vt       *VirtualTun
	resolver *TUNResolver
}

func newTUNDialer(vt *VirtualTun) *tunDialer {
	return &tunDialer{vt: vt, resolver: &TUNResolver{vt: vt}}
}

// Resolve keeps eligible SOCKS5 hostnames available for the shared TCP dialer.
func (d *tunDialer) Resolve(ctx context.Context, host string) (context.Context, net.IP, error) {
	if d.vt.DialDirectTCP4 != nil && d.vt.PublicIPv4Fallback != nil &&
		d.vt.PublicIPv4Fallback(host) != nil {
		return ctx, nil, nil
	}
	return d.resolver.Resolve(ctx, host)
}

// DialContext resolves the hostname before selecting a connection path.
func (d *tunDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	var fallback func(context.Context) ([]netip.Addr, error)
	if d.vt.DialDirectTCP4 != nil && d.vt.PublicIPv4Fallback != nil &&
		(network == "tcp" || network == "tcp4") && net.ParseIP(host) == nil {
		fallback = d.vt.PublicIPv4Fallback(host)
	}

	resolveCtx := ctx
	if fallback != nil {
		var cancel context.CancelFunc
		resolveCtx, cancel = context.WithTimeout(ctx, fallbackPhaseTimeout)
		defer cancel()
	}

	// A literal IP is dialed as given.
	if net.ParseIP(host) == nil {
		_, resolvedIP, resolveErr := d.resolver.Resolve(resolveCtx, host)
		if resolveErr != nil {
			return d.dialPublicFallback(ctx, port, fallback, resolveErr)
		}
		host = resolvedIP.String()
		address = net.JoinHostPort(host, port)
	}

	if d.vt.DialDirectTCP4 != nil && (network == "tcp" || network == "tcp4") {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() && !syntheticIPv4.Contains(ip) {
			if conn, handled, err := d.vt.DialDirectTCP4(ctx, ip, port); handled || err != nil {
				return conn, err
			}
		}
	}

	dialCtx := ctx
	if fallback != nil && net.ParseIP(host).To4() != nil {
		dialCtx = resolveCtx
	} else {
		fallback = nil
	}
	conn, err := d.vt.Tnet.DialContext(dialCtx, network, address)
	if err != nil {
		return d.dialPublicFallback(ctx, port, fallback, err)
	}
	if conn == nil {
		return nil, errors.New("DialContext returned nil conn without error")
	}
	return conn, nil
}

func (d *tunDialer) dialPublicFallback(
	ctx context.Context, port string, resolve func(context.Context) ([]netip.Addr, error), tunnelErr error,
) (net.Conn, error) {
	if resolve == nil || ctx.Err() != nil {
		return nil, tunnelErr
	}
	ctx, cancel := context.WithTimeout(ctx, fallbackPhaseTimeout)
	defer cancel()
	addrs, err := resolve(ctx)
	if err != nil {
		return nil, errors.Join(tunnelErr, err)
	}
	for _, ip := range addrs {
		if !isPublicFallbackIPv4(ip) {
			continue
		}
		conn, handled, err := d.vt.DialDirectTCP4(ctx, ip, port)
		if handled && err == nil && conn != nil {
			return conn, nil
		}
		if err != nil {
			tunnelErr = errors.Join(tunnelErr, err)
		}
	}
	return nil, tunnelErr
}

func isPublicFallbackIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicFallbackIPv4 {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// Dial is DialContext without a context, matching the net.Dialer signature
// the HTTP server uses.
func (d *tunDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
