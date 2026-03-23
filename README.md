# Port Prowler - Network Port Scanner

A Python CLI tool for scanning ports on target systems. Supports TCP, UDP, and SYN stealth scanning with service detection and OS fingerprinting.

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

```bash
# Show help
python3 port_prowler.py --help

# TCP scan - single port
python3 port_prowler.py <target_ip> -p 80 -tcp

# Multiple ports
python3 port_prowler.py <target_ip> -p 80,443,22 -tcp

# Port range
python3 port_prowler.py <target_ip> -p 20-25 -tcp

# UDP scan
python3 port_prowler.py <target_ip> -p 53,67 -udp

# Stealth (SYN) scan - requires sudo
sudo python3 port_prowler.py <target_ip> -p 80,443 -s

# Save results to file
python3 port_prowler.py <target_ip> -p 80,443 -tcp -f results.txt

# Combine multiple scan types
python3 port_prowler.py <target_ip> -p 80 -tcp -udp

# Custom thread count
python3 port_prowler.py <target_ip> -p 1-1024 -tcp --threads 100
```

## Usage

```
python3 port_prowler.py <target_ip> [options]

OPTIONS:
  -p PORTS           Port(s): single (80), comma-separated (80,443), or range (20-25)
  -tcp               TCP connect scan
  -udp               UDP scan
  -s                 Stealth (SYN) scan - requires root
  -f FILENAME        Save results to file
  --threads N        Parallel workers (default: 50)
  -h, --help         Show help
```

## Features

- **Port Specification**: Single (80), multiple (80,443,8080), or ranges (20-25)
- **Three Scan Types**:
  - TCP Connect: Full handshake (reliable, no privileges needed)
  - UDP: Connectionless, finds UDP services (DNS, DHCP)
  - Stealth SYN: Half-open (faster, requires root)
- **Service Detection**: Identifies SSH, FTP, HTTP services with versions
- **OS Detection**: TTL-based fingerprinting (Linux vs Windows)
- **Parallel Scanning**: 50 configurable worker threads
- **Error Handling**: IP validation, port parsing, argument checking

## Port States

- **Open**: Port accepting connections
- **Closed**: Port rejecting connections
- **Filtered**: No response (firewall blocking)

## Scanning Methods

**TCP Connect**: Completes full handshake. Reliable, no root needed, slower, visible in logs.

**UDP**: Sends UDP packets. ICMP "unreachable" = closed, timeout = filtered. Good for DNS/DHCP discovery.

**Stealth (SYN)**: Sends SYN, checks response, sends RST without completing handshake. Faster than TCP, requires root.

## Troubleshooting

| Issue | Fix |
|-------|-----|
| "Permission denied" stealth scan | Use `sudo` |
| Invalid IP error | Use valid IPv4/IPv6 |
| No scan type error | Add `-tcp`, `-udp`, or `-s` |
| No ports error | Add `-p PORTS` |

## Verification

```bash
# Quick verification
python3 port_prowler.py 192.168.56.101 -p 80 -tcp
```
## Requirements

- Python 3.8+
- Scapy (see requirements.txt)
- Root access for stealth scans only
