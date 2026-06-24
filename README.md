# mdnsmap

`mdnsmap` is a Golang CLI for mDNS asset mapping. It sends mDNS PTR discovery queries, aggregates PTR/SRV/TXT/A/AAAA records, then filters discovered assets by target CIDR and port range.

The banner is built from deep mDNS metadata instead of a shallow TCP connect result. For each service it includes at least name, IPv4/IPv6, hostname, TTL, and all TXT fields such as model, firmware, access port, path, or vendor-specific fields.

## Build

```bash
go build -o mdnsmap ./cmd/mdnsmap
```

Go 1.22+ is supported.

## Usage

```bash
./mdnsmap -cidr 192.168.1.0/24 -ports 1-65535 -timeout 8s
```

Useful flags:

```text
-cidr          target IPv4/IPv6 CIDR or comma-separated CIDRs
-ports         port ranges, for example 9,445,5000-5010
-service       extra service seeds, for example _http._tcp.local,_smb._tcp.local
-json          output JSON
-only-ported   drop portless records such as _device-info._tcp.local
-timeout       scan timeout
-interval      mDNS query interval
```

Examples:

```bash
./mdnsmap -cidr 192.168.1.0/24 -ports 9,445,5000,548
./mdnsmap -cidr 192.168.1.0/24,fe80::/10 -ports 1-65535 -json
./mdnsmap -cidr 192.168.1.0/24 -ports 80,443,5000 -service _qdiscover._tcp.local
```

## Output

Text output is intentionally close to common mDNS browse output:

```text
services:
5000/tcp qdiscover:
Name=slw-nas
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessPort=86
accessType=https
displayModel=TS-464C
fwBuildNum=20260214
fwVer=5.2.9
model=TS-X64
answers:
PTR:
_qdiscover._tcp.local
```

JSON output contains structured `ip`, `port`, `host`, `service`, `txt`, and `banner` fields.

## Notes

mDNS traffic uses UDP multicast `224.0.0.251:5353`. Run the scanner on the same L2 network as the assets. Some hosts only answer service-specific queries, so use `-service` when you already know the service type to probe.
