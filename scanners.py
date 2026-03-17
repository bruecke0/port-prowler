def tcp_connect_scan(ip, port, timeout=1.0):
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        if result == 0:
            return "open"
        elif result == 111:  # Connection refused
            return "closed"
        else:
            return "filtered"