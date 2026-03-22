from dataclasses import dataclass

@dataclass
class ScanResult:
    port: int
    protocol: str
    state: str
    service: str = "unknown"
    version : str = "unknown"
    
common_ports = {
    21 : "ftp",
    22 : "ssh", 
    23 : "telnet",
    25 : "smtp",
    53: "dns",
    80 : "http",
    110 : "pop3",
    111 : "rpcbind",
    139 : "netbios",
    143 : "imap",
    443 : "https",
    445 : "smb"
} 
