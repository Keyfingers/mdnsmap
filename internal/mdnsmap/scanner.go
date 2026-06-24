package mdnsmap

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	mdnsIPv4Addr = "224.0.0.251:5353"
	allServices  = "_services._dns-sd._udp.local."
)

type Scanner struct {
	config Config
}

func NewScanner(config Config) *Scanner {
	if config.Timeout == 0 {
		config.Timeout = 5 * time.Second
	}
	if config.QueryInterval == 0 {
		config.QueryInterval = 750 * time.Millisecond
	}
	if len(config.Seeds) == 0 {
		config.Seeds = []string{allServices}
	}
	return &Scanner{config: config}
}

func (s *Scanner) Scan() (Result, error) {
	addr, err := net.ResolveUDPAddr("udp4", mdnsIPv4Addr)
	if err != nil {
		return Result{}, err
	}

	conns, err := listenMDNSIPv4(addr)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()

	collector := newRecordCollector()
	queued := make(map[string]struct{})
	for _, seed := range s.config.Seeds {
		queued[normalizeQueryName(seed)] = struct{}{}
	}

	deadline := time.Now().Add(s.config.Timeout)
	nextQueryAt := time.Time{}
	buf := make([]byte, 65535)

	for time.Now().Before(deadline) {
		now := time.Now()
		if now.After(nextQueryAt) || now.Equal(nextQueryAt) {
			// mDNS 测绘采用两段式发现：先问 _services._dns-sd._udp.local，
			// 拿到具体服务类型后再继续追问该类型下的服务实例。
			queries := mapKeys(queued)
			for _, q := range queries {
				if err := sendPTRQueries(conns, addr, q); err != nil {
					return Result{}, err
				}
			}
			nextQueryAt = now.Add(s.config.QueryInterval)
		}

		readDeadline := minTime(deadline, time.Now().Add(200*time.Millisecond))
		for _, conn := range conns {
			_ = conn.SetReadDeadline(readDeadline)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				if isTimeout(err) {
					continue
				}
				return Result{}, err
			}
			msg := new(dns.Msg)
			if err := msg.Unpack(buf[:n]); err != nil {
				continue
			}
			// 回包中可能同时包含 PTR/SRV/TXT/A/AAAA，collector 会把它们按
			// 服务实例名和主机名关联起来，并返回新发现的服务类型继续查询。
			for _, serviceType := range collector.addMessage(msg) {
				queued[serviceType] = struct{}{}
			}
		}
	}

	return collector.buildResult(s.config), nil
}

func listenMDNSIPv4(addr *net.UDPAddr) ([]*net.UDPConn, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var conns []*net.UDPConn
	var errs []error
	for i := range ifaces {
		iface := ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		// 按网卡加入组播，避免多网卡环境只监听到默认路由所在网卡的响应。
		conn, err := net.ListenMulticastUDP("udp4", &iface, addr)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		if err := conn.SetReadBuffer(1 << 20); err != nil {
			_ = conn.Close()
			errs = append(errs, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		conns = append(conns, conn)
	}
	if len(conns) > 0 {
		return conns, nil
	}

	conn, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		if len(errs) > 0 {
			errs = append(errs, err)
			return nil, errors.Join(errs...)
		}
		return nil, err
	}
	return []*net.UDPConn{conn}, nil
}

func sendPTRQueries(conns []*net.UDPConn, addr *net.UDPAddr, name string) error {
	msg := new(dns.Msg)
	msg.SetQuestion(normalizeQueryName(name), dns.TypePTR)
	msg.RecursionDesired = false
	raw, err := msg.Pack()
	if err != nil {
		return err
	}
	for _, conn := range conns {
		if _, err := conn.WriteToUDP(raw, addr); err != nil {
			return err
		}
	}
	return nil
}

func normalizeQueryName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return allServices
	}
	if name == "services" || name == "_services" {
		return allServices
	}
	if strings.Contains(name, "._tcp") || strings.Contains(name, "._udp") {
		return normalizeDNSName(name)
	}
	if strings.HasPrefix(name, "_") {
		return normalizeDNSName(name + "._tcp.local")
	}
	return normalizeDNSName("_" + name + "._tcp.local")
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func mapKeys[T comparable](m map[T]struct{}) []T {
	keys := make([]T, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}
