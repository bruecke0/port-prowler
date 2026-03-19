from cli import parse_args
from validators import validate_ip
from models import ScanResult
from ports import parse_ports
from scanners import tcp_connect_scan, udp_connect_scan, stealth_connect_scan
from output import print_results, save_results

def main():

    args = parse_args()
    
    if not validate_ip(args.target_ip):
        print(f"Error: Invalid IP address '{args.target_ip}'")
        return
    
    if not args.tcp and not args.udp and not args.s:
        print("Error: Please specify a scan type (-tcp, -udp, -s)")
        return
    
    if not args.ports:
        print("Error: Please specify ports with -p flag")
        return
    try:
        parsed_ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"Error: {e}")
        return

    
    results = []
    
    for port in parsed_ports:
        if args.tcp:
            state = tcp_connect_scan(args.target_ip, port)
            result = ScanResult(port=port, protocol="tcp", state=state.capitalize())
            results.append(result)

        if args.udp:
            state = udp_connect_scan(args.target_ip, port)
            result = ScanResult(port=port, protocol="udp", state=state.capitalize())
            results.append(result)

        if args.s:
            try:
                state = stealth_connect_scan(args.target_ip, port)
            except PermissionError:
                print("Error: stealth scan requires elevated privileges. Run with sudo")
                return
            
            result = ScanResult(port=port, protocol="tcp", state=state.capitalize())
            results.append(result)
    
    print_results(results, args.target_ip)
    
    if args.filename:
        save_results(results, args.target_ip, args.filename)
        print(f"Results saved to {args.filename}")


if __name__ == "__main__":
    main()
