from cli import parse_args
from validators import validate_ip
from ports import parse_ports
from scanners import tcp_connect_scan, udp_connect_scan, stealth_connect_scan, parallel_port_scanner
from output import print_results, save_results
from detect import detect_os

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

    if args.tcp:
        results.extend(
            parallel_port_scanner(
                tcp_connect_scan,
                args.target_ip,
                parsed_ports,
                "tcp",
                args.threads
                )
            )
        
    if args.udp:
        results.extend(
            parallel_port_scanner(
                udp_connect_scan,
                args.target_ip,
                parsed_ports, 
                "udp",
                args.threads
                )
            )

    stealth_scan_performed = False
    if args.s:
        try:
            results.extend(
                parallel_port_scanner(
                stealth_connect_scan,
                args.target_ip,
                parsed_ports,
                "tcp",
                args.threads
                )
            )
            stealth_scan_performed = True
        except PermissionError:
            print("Error: stealth scan requires elevated privileges. Run with sudo")
            return
        
    print_results(results, args.target_ip)
    
    if stealth_scan_performed:
        os_guess = detect_os(args.target_ip, results)
        print(f"OS Guess: {os_guess}")
    
    if args.filename:
        save_results(results, args.target_ip, args.filename, os_guess)
        print(f"Results saved to {args.filename}")


if __name__ == "__main__":
    main()
