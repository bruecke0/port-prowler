import socket
from scapy.all import IP, TCP, ICMP, send, sr1
from concurrent.futures import ThreadPoolExecutor, as_completed
from models import ScanResult, common_ports

def tcp_connect_scan(ip, port, timeout=3.0):
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                return "open"
            elif result in (111, 61, 11): 
                return "closed"
            else:
                if result in (110, 113):  
                    return "filtered"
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

    if state == "open":
        service = common_ports.get(port, "unknown")
    else:
        service = "unknown"

    return ScanResult(port=port, protocol=protocol, state=state.capitalize(), service=service)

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
            except Exception:
                port = future_to_port[future]
                results.append(
                    ScanResult(port=port, protocol=protocol, state="Filtered", service="unknown")
                    )
            
    results.sort(key=lambda result: result.port)
    return results
