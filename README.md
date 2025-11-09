# Simple Network Sniffer

A lightweight, easy-to-use network packet sniffer written in C using libpcap.

## Features

- ✅ **Simple command-line interface** - No complex menus
- ✅ **BPF filtering support** - Capture only what you need
- ✅ **Dual output** - PCAP file for Wireshark + readable log
- ✅ **Smart defaults** - Works out of the box
- ✅ **Clear packet display** - Shows protocol, IPs, ports, and TCP flags

## Quick Start

### Prerequisites

Install libpcap development library:

```bash
# Debian/Ubuntu
sudo apt update
sudo apt install libpcap-dev

# Fedora/RHEL
sudo dnf install libpcap-devel

# Arch Linux
sudo pacman -S libpcap
```

### Build

```bash
make
```

### Run

```bash
# Basic usage (auto-detects interface)
sudo ./mini-sniffer

# Capture on specific interface
sudo ./mini-sniffer -i eth0

# Capture HTTP traffic only
sudo ./mini-sniffer -f 'tcp port 80'

# Show help
./mini-sniffer -h
```

## Usage

```
Usage: ./mini-sniffer [OPTIONS]

Options:
  -i <interface>    Network interface to capture from (default: any)
  -o <file>         Output basename (default: capture)
  -c <count>        Stop after capturing <count> packets (default: unlimited)
  -s <snaplen>      Snapshot length in bytes (default: 65535)
  -p                Disable promiscuous mode (default: enabled)
  -f <filter>       BPF filter expression (e.g., 'tcp port 80')
  -h                Show this help message
```

## Examples

### Capture all traffic on eth0
```bash
sudo ./mini-sniffer -i eth0 -o eth0_capture
```

### Capture DNS queries
```bash
sudo ./mini-sniffer -f 'udp port 53' -o dns_traffic
```

### Capture HTTPS traffic
```bash
sudo ./mini-sniffer -f 'tcp port 443' -o https_traffic
```

### Capture traffic between specific hosts
```bash
sudo ./mini-sniffer -f 'host 192.168.1.100' -o host_traffic
```

### Capture first 100 packets
```bash
sudo ./mini-sniffer -c 100 -o sample
```

### Capture ICMP (ping) traffic
```bash
sudo ./mini-sniffer -f 'icmp' -o ping_traffic
```

## BPF Filter Examples

Common Berkeley Packet Filter expressions:

| Filter | Description |
|--------|-------------|
| `tcp` | TCP traffic only |
| `udp` | UDP traffic only |
| `icmp` | ICMP (ping) traffic |
| `port 80` | Traffic on port 80 |
| `tcp port 443` | HTTPS traffic |
| `host 192.168.1.1` | Traffic to/from specific IP |
| `src host 10.0.0.1` | Traffic from specific source |
| `dst host 10.0.0.1` | Traffic to specific destination |
| `net 192.168.1.0/24` | Traffic within subnet |
| `tcp and port 80` | Combine multiple filters |

## Output Files

The sniffer creates two files:

1. **`<basename>.pcap`** - Binary PCAP file that can be opened with Wireshark
2. **`<basename>.log`** - Human-readable text log with detailed packet information

### Example Console Output

```
=== Simple Network Sniffer ===
Interface: eth0
Promiscuous: enabled
Snapshot length: 65535 bytes
Output: capture.pcap, capture.log

Starting capture... Press Ctrl+C to stop.

[1] TCP: 192.168.1.100:54321 -> 93.184.216.34:443 (66 bytes)
[2] TCP: 93.184.216.34:443 -> 192.168.1.100:54321 (60 bytes)
[3] UDP: 192.168.1.100:53281 -> 8.8.8.8:53 (74 bytes)
[4] ICMP: 192.168.1.1 -> 8.8.8.8 (84 bytes)

Capture stopped. Total packets captured: 4
Files saved:
  - capture.pcap (Wireshark format)
  - capture.log (readable log)
```



## Stopping Capture

Press **Ctrl+C** to stop capturing. The program will:
1. Print a summary of captured packets
2. Close and save both output files
3. Display the file locations
