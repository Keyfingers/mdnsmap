# mdnsmap

`mdnsmap` 是一个使用 Golang 开发的 mDNS 网站测绘 CLI 工具。它接收 IP 网段和端口范围作为输入，发送 mDNS PTR 发现查询，聚合 PTR/SRV/TXT/A/AAAA 记录，再按目标 CIDR 和端口范围过滤资产。

本工具的 banner 来自 mDNS 深度元数据，而不是简单 TCP 连接结果。每个服务至少会输出服务名、IPv4/IPv6、主机名、TTL，并保留所有 TXT 字段，例如设备型号、固件版本、访问端口、路径以及厂商自定义字段。

## 构建

```bash
go build -o mdnsmap ./cmd/mdnsmap
```

支持 Go 1.22 及以上版本。

## 使用方式

```bash
./mdnsmap -cidr 192.168.1.0/24 -ports 1-65535 -timeout 8s
```

常用参数：

```text
-cidr          目标 IPv4/IPv6 CIDR，支持逗号分隔的多个网段
-ports         目标端口范围，例如 9,445,5000-5010
-service       额外服务类型种子，例如 _http._tcp.local,_smb._tcp.local
-json          输出 JSON 格式
-only-ported   丢弃 _device-info._tcp.local 这类无端口记录
-timeout       扫描超时时间
-interval      mDNS 查询间隔
```

示例：

```bash
./mdnsmap -cidr 192.168.1.0/24 -ports 9,445,5000,548
./mdnsmap -cidr 192.168.1.0/24,fe80::/10 -ports 1-65535 -json
./mdnsmap -cidr 192.168.1.0/24 -ports 80,443,5000 -service _qdiscover._tcp.local
```

## 输出格式

文本输出尽量贴近常见 mDNS browse 工具的结果，便于人工查看：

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

JSON 输出包含结构化的 `ip`、`port`、`host`、`service`、`txt` 和 `banner` 字段，适合接入自动化流水线。

## 实现说明

mDNS 使用 UDP 组播地址 `224.0.0.251:5353`。扫描器需要和目标资产处在同一个二层网络内，否则通常无法收到响应。

发现流程分为两步：

1. 查询 `_services._dns-sd._udp.local`，发现网络中暴露的服务类型。
2. 继续查询具体服务类型，例如 `_http._tcp.local`、`_smb._tcp.local`、`_qdiscover._tcp.local`，获取服务实例和详细记录。

部分设备只响应特定服务类型查询。如果已经知道目标服务类型，可以使用 `-service` 主动补充查询种子。

`_device-info._tcp.local` 等记录可能没有 SRV 端口，但 TXT 中常包含设备型号等高价值识别信息，因此默认会保留；如只需要有端口的服务，可使用 `-only-ported`。
