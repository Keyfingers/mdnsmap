package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"mdnsmap/internal/mdnsmap"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		cidr        string
		ports       string
		timeout     time.Duration
		interval    time.Duration
		services    string
		jsonOutput  bool
		onlyPorted  bool
		showVersion bool
	)

	flag.StringVar(&cidr, "cidr", "", "target IPv4/IPv6 CIDR or comma-separated CIDRs, for example 192.168.1.0/24")
	flag.StringVar(&ports, "ports", "", "target port range, for example 1-1024,5000,8080-8090")
	flag.DurationVar(&timeout, "timeout", 5*time.Second, "scan timeout")
	flag.DurationVar(&interval, "interval", 750*time.Millisecond, "mDNS query interval")
	flag.StringVar(&services, "service", "", "extra service type seeds, comma-separated, for example _http._tcp.local,_smb._tcp.local")
	flag.BoolVar(&jsonOutput, "json", false, "write JSON output")
	flag.BoolVar(&onlyPorted, "only-ported", false, "drop portless mDNS records such as _device-info._tcp.local")
	flag.BoolVar(&showVersion, "version", false, "show version")
	flag.Parse()

	if showVersion {
		fmt.Println("mdnsmap 0.1.0")
		return nil
	}
	if cidr == "" || ports == "" {
		flag.Usage()
		return fmt.Errorf("-cidr and -ports are required")
	}

	networks, err := mdnsmap.ParseCIDRs(cidr)
	if err != nil {
		return err
	}
	portFilter, err := mdnsmap.ParsePortFilter(ports)
	if err != nil {
		return err
	}

	config := mdnsmap.Config{
		CIDRs:           networks,
		Ports:           portFilter,
		Timeout:         timeout,
		QueryInterval:   interval,
		Seeds:           parseSeeds(services),
		IncludePortless: !onlyPorted,
	}

	result, err := mdnsmap.NewScanner(config).Scan()
	if err != nil {
		return err
	}
	if jsonOutput {
		return mdnsmap.WriteJSON(os.Stdout, result)
	}
	return mdnsmap.WriteText(os.Stdout, result)
}

func parseSeeds(input string) []string {
	var seeds []string
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			seeds = append(seeds, part)
		}
	}
	return seeds
}
