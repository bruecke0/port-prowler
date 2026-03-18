import socket

def tcp_connect_scan(ip, port, timeout=1.0):

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        if result == 0:
            return "open"
        elif result == 111:  # Connection refused
            return "closed"
        else:
            return "filtered"
        
def udp_connect_scan(ip, port, timeout=2.0):

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(b"test", (ip, port))
            data, _ = sock.recvfrom(1024)
            return "open"
        except socket.timeout:
            return "filtered"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "filtered"