from scapy.all import IP, TCP, sr1, send

def guess_os_from_ttl(ttl):
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Likely Linux/Unix"
    if ttl <= 128:
        return "Possibly Windows"
    return "Unknown"

def get_reply_ttl(ip, port, timeout=1.0):
    packet = IP(dst=ip) / TCP (dport=port, flags="S")
    response = sr1(packet, timeout=timeout, verbose=0)

    if response is None:
        return None
    
    if response.haslayer(IP):
        ttl = response[IP].ttl

        if response.haslayer(TCP) and response[TCP].flags == 0x12:
            send(
                IP(src=response[IP].dst, dst=response[IP].src) /
                TCP(
                    sport=response[TCP].dport,
                    dport=response[TCP].sport,
                    flags="R",
                    seq=response[TCP].ack
                ),
                verbose=0
            )
            return ttl
        
        return None
    
def detect_os(ip, results):
    for result in results:
        if result.protocol == "tcp" and result.state == "Open":
            ttl = get_reply_ttl(ip, result.port)
            return guess_os_from_ttl(ttl)
        
        return "Unknown"
