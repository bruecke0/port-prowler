import argparse

def parse_args():
    parser = argparse.ArgumentParser(
        usage = '%(prog)s [options] target_ip',
        description= "Port-Prowler - scan specified ports on a target IP address , " \
        "determining their state(open, closed, filtered)",
        add_help=False
    )

    parser.add_argument("target_ip", help="Target IP address to scan")
    
    options = parser.add_argument_group("OPTIONS")
    options.add_argument("-h", "--help", action = "help", help=argparse.SUPPRESS)
    options.add_argument("-p", dest="ports", help="Specify ports (single, multiple comma-separated, or range)")
    options.add_argument("-tcp", dest="tcp", action="store_true", help="Perform TCP scan")
    options.add_argument("-udp", dest="udp", action="store_true", help="Perform UDP scan")
    options.add_argument("-s", dest="s", action="store_true", help="Perform stealth scan")
    options.add_argument("-f", dest="filename", help="Save output to file")
    options.add_argument("--threads", type=int, default=50, help="Number of parallel workers")

    return parser.parse_args()

    
if __name__ == "__main__":
    parse_args()