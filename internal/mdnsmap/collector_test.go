package mdnsmap

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestCollectorBuildsDeepBanner(t *testing.T) {
	collector := newRecordCollector()
	msg := &dns.Msg{
		Answer: []dns.RR{
			ptr("_services._dns-sd._udp.local.", "_qdiscover._tcp.local.", 10),
			ptr("_qdiscover._tcp.local.", "slw-nas._qdiscover._tcp.local.", 10),
			srv("slw-nas._qdiscover._tcp.local.", "slw-nas.local.", 5000, 10),
			txt("slw-nas._qdiscover._tcp.local.", []string{
				"accessType=https",
				"accessPort=86",
				"model=TS-X64",
				"displayModel=TS-464C",
				"fwVer=5.2.9",
				"fwBuildNum=20260214",
			}, 10),
			a("slw-nas.local.", "192.168.1.10", 10),
			aaaa("slw-nas.local.", "fe80::265e:beff:fe69:a313", 10),
		},
	}
	collector.addMessage(msg)

	cidrs, err := ParseCIDRs("192.168.1.0/24,fe80::/10")
	if err != nil {
		t.Fatal(err)
	}
	ports, err := ParsePortFilter("5000")
	if err != nil {
		t.Fatal(err)
	}
	result := collector.buildResult(Config{CIDRs: cidrs, Ports: ports, IncludePortless: true})
	if got, want := len(result.Services), 1; got != want {
		t.Fatalf("service count = %d, want %d", got, want)
	}

	service := result.Services[0]
	if service.IP != "192.168.1.10" || service.Port != 5000 || service.Service != "qdiscover" {
		t.Fatalf("unexpected service: %+v", service)
	}
	for _, want := range []string{
		"Name=slw-nas",
		"IPv4=192.168.1.10",
		"IPv6=fe80::265e:beff:fe69:a313",
		"Hostname=slw-nas.local",
		"TTL=10",
		"accessType=https",
		"accessPort=86",
		"model=TS-X64",
		"displayModel=TS-464C",
		"fwVer=5.2.9",
		"fwBuildNum=20260214",
	} {
		if !strings.Contains(service.Banner, want) {
			t.Fatalf("banner missing %q:\n%s", want, service.Banner)
		}
	}
}

func ptr(name, target string, ttl uint32) dns.RR {
	return &dns.PTR{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl}, Ptr: target}
}

func srv(name, target string, port uint16, ttl uint32) dns.RR {
	return &dns.SRV{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl}, Port: port, Target: target}
}

func txt(name string, values []string, ttl uint32) dns.RR {
	return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: values}
}

func a(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip)}
}

func aaaa(name, ip string, ttl uint32) dns.RR {
	return &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: net.ParseIP(ip)}
}
