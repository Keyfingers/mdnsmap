package mdnsmap

import (
	"net"
	"time"
)

type Config struct {
	CIDRs           []*net.IPNet
	Ports           PortFilter
	Timeout         time.Duration
	QueryInterval   time.Duration
	Seeds           []string
	IncludePortless bool
}

type Result struct {
	Services []Service `json:"services"`
	Answers  Answers   `json:"answers"`
}

type Answers struct {
	PTR []string `json:"ptr"`
}

type Service struct {
	IP       string   `json:"ip,omitempty"`
	Port     int      `json:"port,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Service  string   `json:"service"`
	Host     string   `json:"host,omitempty"`
	Name     string   `json:"name,omitempty"`
	IPv4     []string `json:"ipv4,omitempty"`
	IPv6     []string `json:"ipv6,omitempty"`
	TTL      uint32   `json:"ttl,omitempty"`
	TXT      []string `json:"txt,omitempty"`
	Banner   string   `json:"banner"`
}
