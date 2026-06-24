package mdnsmap

import (
	"fmt"
	"net"
	"strings"
)

func ParseCIDRs(input string) ([]*net.IPNet, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, fmt.Errorf("cidr is required")
	}

	var networks []*net.IPNet
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if !strings.Contains(part, "/") {
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, fmt.Errorf("invalid ip/cidr %q", part)
			}
			if ip.To4() != nil {
				part += "/32"
			} else {
				part += "/128"
			}
		}

		_, network, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %w", part, err)
		}
		networks = append(networks, network)
	}

	if len(networks) == 0 {
		return nil, fmt.Errorf("cidr is required")
	}
	return networks, nil
}

func ipInCIDRs(ip string, networks []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range networks {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}
