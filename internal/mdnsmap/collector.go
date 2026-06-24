package mdnsmap

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

type serviceInstance struct {
	Name       string
	Type       string
	TTL        uint32
	Discovered int
}

type srvRecord struct {
	Target string
	Port   int
	TTL    uint32
}

type txtRecord struct {
	Fields []string
	TTL    uint32
}

type recordCollector struct {
	serviceTypes map[string]struct{}
	ptrAnswers   map[string]struct{}
	instances    map[string]serviceInstance
	srv          map[string]srvRecord
	txt          map[string]txtRecord
	a            map[string]map[string]uint32
	aaaa         map[string]map[string]uint32
	order        int
}

func newRecordCollector() *recordCollector {
	return &recordCollector{
		serviceTypes: make(map[string]struct{}),
		ptrAnswers:   make(map[string]struct{}),
		instances:    make(map[string]serviceInstance),
		srv:          make(map[string]srvRecord),
		txt:          make(map[string]txtRecord),
		a:            make(map[string]map[string]uint32),
		aaaa:         make(map[string]map[string]uint32),
	}
}

func (c *recordCollector) addMessage(msg *dns.Msg) []string {
	var newTypes []string
	for _, rr := range append(append(msg.Answer, msg.Ns...), msg.Extra...) {
		for _, serviceType := range c.addRecord(rr) {
			newTypes = append(newTypes, serviceType)
		}
	}
	return newTypes
}

func (c *recordCollector) addRecord(rr dns.RR) []string {
	switch v := rr.(type) {
	case *dns.PTR:
		name := normalizeDNSName(v.Hdr.Name)
		ptr := normalizeDNSName(v.Ptr)
		// _services._dns-sd._udp.local 的 PTR 指向服务类型，例如 _http._tcp.local。
		// 新服务类型会被返回给扫描器，后续继续查询该类型下的实例。
		if isServiceType(ptr) {
			c.ptrAnswers[trimDot(ptr)] = struct{}{}
			if _, ok := c.serviceTypes[ptr]; !ok {
				c.serviceTypes[ptr] = struct{}{}
				return []string{ptr}
			}
		}
		// 服务类型的 PTR 指向具体实例，例如 slw-nas._qdiscover._tcp.local。
		if isServiceType(name) {
			inst := normalizeDNSName(v.Ptr)
			if _, ok := c.instances[inst]; !ok {
				c.order++
				c.instances[inst] = serviceInstance{
					Name:       inst,
					Type:       name,
					TTL:        v.Hdr.Ttl,
					Discovered: c.order,
				}
			}
		}
	case *dns.SRV:
		name := normalizeDNSName(v.Hdr.Name)
		c.srv[name] = srvRecord{
			Target: normalizeDNSName(v.Target),
			Port:   int(v.Port),
			TTL:    v.Hdr.Ttl,
		}
	case *dns.TXT:
		name := normalizeDNSName(v.Hdr.Name)
		fields := append([]string(nil), v.Txt...)
		sort.Strings(fields)
		c.txt[name] = txtRecord{Fields: fields, TTL: v.Hdr.Ttl}
	case *dns.A:
		c.addIP(c.a, normalizeDNSName(v.Hdr.Name), v.A.String(), v.Hdr.Ttl)
	case *dns.AAAA:
		c.addIP(c.aaaa, normalizeDNSName(v.Hdr.Name), v.AAAA.String(), v.Hdr.Ttl)
	}
	return nil
}

func (c *recordCollector) addIP(store map[string]map[string]uint32, host, ip string, ttl uint32) {
	if net.ParseIP(ip) == nil {
		return
	}
	if _, ok := store[host]; !ok {
		store[host] = make(map[string]uint32)
	}
	if old, ok := store[host][ip]; !ok || ttl < old {
		store[host][ip] = ttl
	}
}

func (c *recordCollector) buildResult(cfg Config) Result {
	var services []Service
	for _, inst := range c.instances {
		service := c.buildService(inst, cfg)
		if service == nil {
			continue
		}
		services = append(services, *service)
	}

	sort.SliceStable(services, func(i, j int) bool {
		if services[i].Port == 0 && services[j].Port != 0 {
			return false
		}
		if services[i].Port != 0 && services[j].Port == 0 {
			return true
		}
		if services[i].Port != services[j].Port {
			return services[i].Port < services[j].Port
		}
		if services[i].Service != services[j].Service {
			return services[i].Service < services[j].Service
		}
		return services[i].Host < services[j].Host
	})

	ptr := make([]string, 0, len(c.ptrAnswers))
	for answer := range c.ptrAnswers {
		ptr = append(ptr, answer)
	}
	sort.Strings(ptr)

	return Result{
		Services: services,
		Answers:  Answers{PTR: ptr},
	}
}

func (c *recordCollector) buildService(inst serviceInstance, cfg Config) *Service {
	srv, hasSRV := c.srv[inst.Name]
	txt := c.txt[inst.Name]
	serviceName, protocol := parseServiceType(inst.Type)
	name := instanceDisplayName(inst.Name, inst.Type)

	port := 0
	host := ""
	if hasSRV {
		port = srv.Port
		host = srv.Target
	} else {
		// _device-info._tcp.local 等记录可能只有 PTR/TXT，没有 SRV 端口。
		// 这里按实例名推断主机名，尽量保留设备型号等有价值的 banner 信息。
		host = inferHostFromInstance(name)
	}

	if port == 0 {
		if !cfg.IncludePortless {
			return nil
		}
	} else if !cfg.Ports.Contains(port) {
		return nil
	}

	ipv4, ipv4TTL := ipsAndTTL(c.a[host])
	ipv6, ipv6TTL := ipsAndTTL(c.aaaa[host])
	if len(cfg.CIDRs) > 0 && !anyIPInCIDR(ipv4, ipv6, cfg.CIDRs) {
		return nil
	}

	ttl := minTTL(inst.TTL, srv.TTL, txt.TTL, ipv4TTL, ipv6TTL)
	host = trimDot(host)

	svc := Service{
		IP:       firstMatchingIP(ipv4, ipv6, cfg.CIDRs),
		Port:     port,
		Protocol: protocol,
		Service:  serviceName,
		Host:     host,
		Name:     name,
		IPv4:     ipv4,
		IPv6:     ipv6,
		TTL:      ttl,
		TXT:      append([]string(nil), txt.Fields...),
	}
	// banner 是资产识别的核心输出：SRV 提供端口和主机，A/AAAA 提供地址，
	// TXT 提供型号、固件、路径等厂商扩展字段。
	svc.Banner = buildBanner(svc)
	return &svc
}

func buildBanner(s Service) string {
	lines := []string{
		"Name=" + s.Name,
	}
	for _, ip := range s.IPv4 {
		lines = append(lines, "IPv4="+ip)
	}
	for _, ip := range s.IPv6 {
		lines = append(lines, "IPv6="+ip)
	}
	if s.Host != "" {
		lines = append(lines, "Hostname="+s.Host)
	}
	if s.TTL > 0 {
		lines = append(lines, "TTL="+strconv.FormatUint(uint64(s.TTL), 10))
	}
	lines = append(lines, s.TXT...)
	return strings.Join(lines, "\n")
}

func anyIPInCIDR(v4, v6 []string, networks []*net.IPNet) bool {
	for _, ip := range append(v4, v6...) {
		if ipInCIDRs(ip, networks) {
			return true
		}
	}
	return false
}

func firstMatchingIP(v4, v6 []string, networks []*net.IPNet) string {
	for _, ip := range append(v4, v6...) {
		if len(networks) == 0 || ipInCIDRs(ip, networks) {
			return ip
		}
	}
	return ""
}

func ipsAndTTL(records map[string]uint32) ([]string, uint32) {
	ips := make([]string, 0, len(records))
	var ttl uint32
	for ip, recordTTL := range records {
		ips = append(ips, ip)
		ttl = minTTL(ttl, recordTTL)
	}
	sort.Slice(ips, func(i, j int) bool {
		return bytesIPLess(net.ParseIP(ips[i]), net.ParseIP(ips[j]))
	})
	return ips, ttl
}

func bytesIPLess(a, b net.IP) bool {
	if a == nil || b == nil {
		return fmt.Sprint(a) < fmt.Sprint(b)
	}
	return string(a.To16()) < string(b.To16())
}

func minTTL(values ...uint32) uint32 {
	var out uint32
	for _, value := range values {
		if value == 0 {
			continue
		}
		if out == 0 || value < out {
			out = value
		}
	}
	return out
}

func normalizeDNSName(name string) string {
	return strings.ToLower(dns.Fqdn(name))
}

func trimDot(name string) string {
	return strings.TrimSuffix(name, ".")
}

func isServiceType(name string) bool {
	name = normalizeDNSName(name)
	labels := dns.SplitDomainName(name)
	if len(labels) != 3 {
		return false
	}
	// 必须按 label 判断服务类型，不能只看后缀；服务实例本身也会以 ._tcp.local 结尾。
	return strings.HasPrefix(labels[0], "_") &&
		(labels[1] == "_tcp" || labels[1] == "_udp") &&
		labels[2] == "local"
}

func parseServiceType(serviceType string) (service, protocol string) {
	labels := dns.SplitDomainName(serviceType)
	if len(labels) < 2 {
		return trimDot(serviceType), ""
	}
	service = strings.TrimPrefix(labels[0], "_")
	protocol = strings.TrimPrefix(labels[1], "_")
	return decodeDNSEscapes(service), decodeDNSEscapes(protocol)
}

func instanceDisplayName(instance, serviceType string) string {
	instance = normalizeDNSName(instance)
	serviceType = normalizeDNSName(serviceType)
	name := strings.TrimSuffix(instance, serviceType)
	name = strings.TrimSuffix(name, ".")
	return decodeDNSEscapes(name)
}

func inferHostFromInstance(name string) string {
	base := strings.TrimSpace(name)
	if idx := strings.Index(base, "("); idx >= 0 {
		base = strings.TrimSpace(base[:idx])
	}
	if base == "" {
		return ""
	}
	return normalizeDNSName(base + ".local")
}

func decodeDNSEscapes(input string) string {
	var b strings.Builder
	for i := 0; i < len(input); i++ {
		if input[i] != '\\' {
			b.WriteByte(input[i])
			continue
		}
		if i+3 < len(input) && isDigit(input[i+1]) && isDigit(input[i+2]) && isDigit(input[i+3]) {
			value, err := strconv.Atoi(input[i+1 : i+4])
			if err == nil {
				b.WriteByte(byte(value))
				i += 3
				continue
			}
		}
		if i+1 < len(input) {
			i++
			b.WriteByte(input[i])
		}
	}
	return b.String()
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
