import socket
import re
from scapy.all import IP, TCP, ICMP, send, sr1
from concurrent.futures import ThreadPoolExecutor, as_completed
from models import ScanResult, common_ports

def tcp_connect_scan(ip, port, timeout=3.0):
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            print(f"Port {port} connect_ex result: {result}")
            if result == 0:
                return "open"
            elif result in (111, 61): 
                return "closed"
            else: 
                return "filtered"
    
    except socket.timeout:
        return "filtered"
    except Exception :
        return "filtered"
        
def udp_connect_scan(ip, port, timeout=2.0):

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(b"test", (ip, port))
            sock.recvfrom(1024)
            return "open"
        except socket.timeout:
            return "filtered"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "filtered"
        
def stealth_connect_scan(ip, port, timeout=1.0):
    packet = IP(dst=ip) / TCP(dport=port, flags="S")
    response = sr1(packet, timeout=timeout, verbose=0)

    if response is None:
        return "filtered"
    
    if response.haslayer(TCP):
        tcp_layer = response.getlayer(TCP)
        flags = tcp_layer.flags

        if flags == 0x12: 
            send(
                IP(src=response[IP].dst, dst=response[IP].src) /
                TCP(
                sport=response[TCP].dport, 
                dport=response[TCP].sport, 
                flags="R",
                seq=response[TCP].ack
            ),
            verbose=0)

            return "open"
        
        elif flags == 0x14:
            return "closed"
        
    if response.haslayer(ICMP):
        return "filtered"
    
    return "filtered"


def run_single_scan(scan_func, ip, port, protocol):
    state = scan_func(ip, port)

    service, version = detect_service_and_version(ip, port, protocol, state)

    return ScanResult(
        port=port,
        protocol=protocol,
        state=state.capitalize(),
        service=service,
        version=version
    )

def parallel_port_scanner(scan_func, ip, ports, protocol, max_workers=50):
    results = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(run_single_scan, scan_func, ip, port, protocol): port
            for port in ports
        }

        for future in as_completed(future_to_port):
            try:
                results.append(future.result())
            except Exception as e:
                port = future_to_port[future]
                print(f"Error scanning port {port}: {e}")
                results.append(
                    ScanResult(
                        port=port,
                        protocol=protocol,
                        state="Filtered",
                        service="unknown",
                        version="unknown")
                    )
            
    results.sort(key=lambda result: result.port)
    return results

def grab_banner(ip, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner if banner else None
    except Exception:
        return None
    
def probe_http(ip, port, timeout=1.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            request = b"HEAD / HTTP/1.0\r\n\r\n"
            sock.sendall(request)
            response = sock.recv(1024).decode(errors="ignore")
            return response if response else None
    except Exception:
        return None
    
def parse_ssh_banner(banner):
    if banner and banner.startswith("SSH-"):
        version = banner.replace("SSH-2.0-", "").strip()
        return "ssh", version
    return None, None

def parse_ftp_banner(banner):
    if banner and banner.startswith("220"):
        if "FTP" in banner or "vsFTPd" in banner or "ftp" in banner.lower():
            match = re.search(r"(vsFTPd\s+[^\s\)]+)", banner, re.IGNORECASE)
            if match:
                return "ftp", match.group(1)
            return "ftp", banner
        return None, None
    return None, None
    
def parse_http_response(response):
    if response and response.startswith("HTTP/"):
        match = re.search(r"^Server:\s*(.+)$", response, re.MULTILINE | re.IGNORECASE)
        if match:
            return "http", match.group(1).strip()
        return "http", response
    return None, None
 
def detect_service_and_version(ip, port, protocol, state):
    if state != "open":
        return "unknown", "unknown"
    
    if protocol != "tcp":
        return common_ports.get(port, "unknown"), "unknown"
    
    banner = grab_banner(ip, port)

    service, version = parse_ssh_banner(banner)
    if service:
        return service, version
    
    service, version = parse_ftp_banner(banner)
    if service:
        return service, version
    
    response = probe_http(ip, port)
    service, version = parse_http_response(response)
    if service:
        return service, version
    
    return common_ports.get(port, "unknown"), "unknown"

