"""
Custom Network Scanner - Main CLI Application

A powerful network reconnaissance tool for authorized security testing.
Performs ARP host discovery and TCP SYN port scanning.

Author: Vaibhav Deep Singh
License: MIT
"""

import argparse
import sys
import time
import json
import csv
from datetime import datetime
from typing import List, Dict
from tabulate import tabulate
from colorama import Fore, Style, init

# Import utility modules
from utils.privilege_check import verify_environment
from utils.validation import (
    validate_target, parse_ports, validate_timeout,
    validate_delay, validate_threads, validate_ip, validate_subnet
)
from utils.logger import setup_logger, log_scan_start, log_scan_complete

# Import scanner modules
from scanner.arp_scanner import ARPScanner
from scanner.syn_scanner import SYNScanner
from scanner.fingerprinting import (
    guess_os_from_ttl, identify_service, reverse_dns_lookup
)

# Initialize colorama
init(autoreset=True)


def show_banner():
    """Display application banner with legal disclaimer."""
    banner = f"""
{Fore.CYAN}╔════════════════════════════════════════════════════════════════════╗
║                                                                    ║
║              {Style.BRIGHT}CUSTOM NETWORK SCANNER v1.0{Style.RESET_ALL}{Fore.CYAN}                      ║
║                                                                    ║
║              Advanced Network Reconnaissance Tool                 ║
║                                                                    ║
╚════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
    print(banner)


def show_legal_disclaimer():
    """Display legal disclaimer and require acknowledgment."""
    disclaimer = f"""
{Fore.RED}{Style.BRIGHT}╔════════════════════════════════════════════════════════════════════╗
║                                                                    ║
║                      ⚠️  LEGAL DISCLAIMER ⚠️                       ║
║                                                                    ║
╠════════════════════════════════════════════════════════════════════╣
║                                                                    ║
║  This tool is for AUTHORIZED USE ONLY.                            ║
║  Unauthorized network scanning is ILLEGAL.                        ║
║                                                                    ║
║  You must have explicit written permission to scan any network    ║
║  that you do not own.                                             ║
║                                                                    ║
║  By proceeding, you accept full responsibility for your actions   ║
║  and agree to comply with all applicable laws and regulations.    ║
║                                                                    ║
║  The authors assume NO LIABILITY for misuse or damage caused      ║
║  by this software.                                                ║
║                                                                    ║
╚════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
    print(disclaimer)
    
    try:
        response = input(f"\n{Fore.YELLOW}Type 'I AGREE' to acknowledge and continue, or Ctrl+C to exit: {Style.RESET_ALL}")
        if response.strip().upper() != 'I AGREE':
            print(f"\n{Fore.RED}You must agree to the terms to use this tool.{Style.RESET_ALL}")
            sys.exit(0)
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Scan cancelled by user.{Style.RESET_ALL}")
        sys.exit(0)
    
    print(f"\n{Fore.GREEN}✓ Disclaimer acknowledged{Style.RESET_ALL}\n")


def parse_arguments():
    """
    Parse command-line arguments.
    
    Returns:
        argparse.Namespace: Parsed arguments
    """
    parser = argparse.ArgumentParser(
        description='Custom Network Scanner - Authorized Use Only',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a single host on common ports
  sudo python main.py --target 192.168.1.1 --ports 1-1000

  # Scan entire subnet on specific ports
  sudo python main.py --target 192.168.1.0/24 --ports 22,80,443,3306

  # Fast scan with many threads
  sudo python main.py --target 192.168.1.1 --ports 1-10000 --threads 50

  # Slow/stealthy scan with delays
  sudo python main.py --target 192.168.1.1 --ports 1-1000 --delay 0.5 --threads 5

  # Scan and export results
  sudo python main.py --target 192.168.1.0/24 --ports 1-1000 --output results

For more information, see README.md
        """
    )
    
    # Required arguments
    parser.add_argument(
        '--target', '-t',
        required=True,
        help='Target IP address or subnet in CIDR notation (e.g., 192.168.1.1 or 192.168.1.0/24)'
    )
    
    # Optional arguments
    parser.add_argument(
        '--ports', '-p',
        default='1-1000',
        help='Ports to scan (single: 80, range: 1-1000, list: 22,80,443, mixed: 22,80-100,443) [default: 1-1000]'
    )
    
    parser.add_argument(
        '--timeout',
        type=float,
        default=1.0,
        help='Response timeout in seconds [default: 1.0]'
    )
    
    parser.add_argument(
        '--delay',
        type=float,
        default=0.0,
        help='Delay between packets in seconds (for rate limiting) [default: 0]'
    )
    
    parser.add_argument(
        '--threads',
        type=int,
        default=10,
        help='Number of concurrent threads [default: 10]'
    )
    
    parser.add_argument(
        '--output', '-o',
        help='Output file prefix (generates .json and .csv files)'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output (DEBUG level)'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Minimal output (errors only)'
    )
    
    parser.add_argument(
        '--no-disclaimer',
        action='store_true',
        help='Skip legal disclaimer (use only if you have read and agreed)'
    )
    
    return parser.parse_args()


def discover_hosts(target: str, logger) -> List[Dict]:
    """
    Discover live hosts using ARP scanning.
    
    Args:
        target: IP address or subnet
        logger: Logger instance
        
    Returns:
        List of discovered hosts with IP and MAC addresses
    """
    # Check if target is a subnet or single IP
    is_subnet = '/' in target
    
    if is_subnet:
        logger.info(f"Performing ARP scan to discover hosts in {target}")
        scanner = ARPScanner(logger=logger)
        hosts = scanner.scan(target, timeout=2.0)
        
        if not hosts:
            logger.warning("No hosts discovered via ARP scan")
            return []
        
        logger.info(f"Discovered {len(hosts)} live hosts")
        return hosts
    else:
        # Single IP - create host entry without ARP scan
        logger.info(f"Target is single IP: {target}")
        return [{'ip': target, 'mac': None}]


def scan_host(host: Dict, ports: List[int], args, logger) -> Dict:
    """
    Scan a single host for open ports and gather intelligence.
    
    Args:
        host: Dictionary with 'ip' and 'mac' keys
        ports: List of ports to scan
        args: Command-line arguments
        logger: Logger instance
        
    Returns:
        Dictionary with complete host information
    """
    ip = host['ip']
    mac = host['mac']
    
    logger.info(f"Scanning {ip}...")
    
    # Perform SYN scan
    scanner = SYNScanner(threads=args.threads, logger=logger)
    port_results = scanner.scan(ip, ports, timeout=args.timeout, delay=args.delay)
    
    # Gather intelligence on open ports
    open_ports = []
    os_guess = None
    
    for port, info in port_results.items():
        if info['state'] == 'open':
            # Identify service
            service = identify_service(port)
            
            # OS fingerprinting from TTL (use first open port)
            if os_guess is None and info['ttl']:
                os_guess = guess_os_from_ttl(info['ttl'])
            
            open_ports.append({
                'port': port,
                'service': service,
                'state': info['state'],
                'ttl': info['ttl']
            })
    
    # Reverse DNS lookup
    hostname = reverse_dns_lookup(ip)
    
    return {
        'ip': ip,
        'mac': mac,
        'hostname': hostname,
        'os_guess': os_guess or 'Unknown',
        'open_ports': open_ports,
        'total_ports_scanned': len(ports)
    }


def display_results(results: List[Dict], logger):
    """
    Display scan results in a formatted table.
    
    Args:
        results: List of host scan results
        logger: Logger instance
    """
    if not results:
        logger.warning("No results to display")
        return
    
    # Prepare table data
    table_data = []
    
    for host in results:
        if not host['open_ports']:
            # No open ports found
            table_data.append([
                host['ip'],
                '-',
                'No open ports',
                '-',
                host['os_guess']
            ])
        else:
            # Add row for each open port
            for i, port_info in enumerate(host['open_ports']):
                # Only show IP, MAC, hostname, and OS on first row for this host
                if i == 0:
                    table_data.append([
                        host['ip'],
                        port_info['port'],
                        f"{Fore.GREEN}{port_info['state']}{Style.RESET_ALL}",
                        port_info['service'],
                        host['os_guess']
                    ])
                else:
                    table_data.append([
                        '',  # Empty IP for subsequent ports
                        port_info['port'],
                        f"{Fore.GREEN}{port_info['state']}{Style.RESET_ALL}",
                        port_info['service'],
                        ''  # Empty OS guess
                    ])
    
    # Display table
    print("\n" + "="*80)
    print(f"{Style.BRIGHT}SCAN RESULTS{Style.RESET_ALL}")
    print("="*80)
    
    headers = ['IP Address', 'Port', 'State', 'Service', 'OS Guess']
    print(tabulate(table_data, headers=headers, tablefmt='grid'))
    
    # Display summary
    print("\n" + "="*80)
    print(f"{Style.BRIGHT}SUMMARY{Style.RESET_ALL}")
    print("="*80)
    
    total_hosts = len(results)
    total_open_ports = sum(len(host['open_ports']) for host in results)
    total_ports_scanned = sum(host['total_ports_scanned'] for host in results)
    
    print(f"Hosts discovered:      {total_hosts}")
    print(f"Total ports scanned:   {total_ports_scanned}")
    print(f"Open ports found:      {total_open_ports}")
    print("="*80 + "\n")


def export_json(results: List[Dict], filename: str, metadata: Dict, logger):
    """
    Export results to JSON format.
    
    Args:
        results: List of host scan results
        filename: Output filename (without extension)
        metadata: Scan metadata
        logger: Logger instance
    """
    output_file = f"{filename}.json"
    
    data = {
        'scan_metadata': metadata,
        'results': results
    }
    
    try:
        with open(output_file, 'w') as f:
            json.dump(data, f, indent=2)
        logger.info(f"Results exported to {output_file}")
        print(f"{Fore.GREEN}✓ JSON exported: {output_file}{Style.RESET_ALL}")
    except Exception as e:
        logger.error(f"Failed to export JSON: {e}")


def export_csv(results: List[Dict], filename: str, logger):
    """
    Export results to CSV format.
    
    Args:
        results: List of host scan results
        filename: Output filename (without extension)
        logger: Logger instance
    """
    output_file = f"{filename}.csv"
    
    try:
        with open(output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Write header
            writer.writerow([
                'timestamp', 'ip', 'mac', 'hostname', 'os_guess',
                'port', 'service', 'state', 'ttl'
            ])
            
            # Write data
            timestamp = datetime.now().isoformat()
            for host in results:
                if not host['open_ports']:
                    # Write row even if no open ports
                    writer.writerow([
                        timestamp,
                        host['ip'],
                        host['mac'] or '',
                        host['hostname'] or '',
                        host['os_guess'],
                        '',
                        '',
                        'no_open_ports',
                        ''
                    ])
                else:
                    for port_info in host['open_ports']:
                        writer.writerow([
                            timestamp,
                            host['ip'],
                            host['mac'] or '',
                            host['hostname'] or '',
                            host['os_guess'],
                            port_info['port'],
                            port_info['service'],
                            port_info['state'],
                            port_info['ttl'] or ''
                        ])
        
        logger.info(f"Results exported to {output_file}")
        print(f"{Fore.GREEN}✓ CSV exported: {output_file}{Style.RESET_ALL}")
    except Exception as e:
        logger.error(f"Failed to export CSV: {e}")


def main():
    """Main application entry point."""
    # Show banner
    show_banner()
    
    # Parse arguments
    args = parse_arguments()
    
    # Show legal disclaimer (unless skipped)
    if not args.no_disclaimer:
        show_legal_disclaimer()
    
    # Verify environment (platform and privileges)
    verify_environment()
    
    # Setup logger
    logger = setup_logger(
        verbose=args.verbose,
        quiet=args.quiet
    )
    
    try:
        # Validate inputs
        logger.info("Validating inputs...")
        target = validate_target(args.target)
        ports = parse_ports(args.ports)
        timeout = validate_timeout(args.timeout)
        delay = validate_delay(args.delay)
        threads = validate_threads(args.threads)
        
        logger.info(f"✓ Inputs validated")
        
        # Log scan start
        log_scan_start(
            logger, target, args.ports,
            timeout=timeout, delay=delay, threads=threads
        )
        
        scan_start_time = time.time()
        
        # Step 1: Discover hosts
        hosts = discover_hosts(target, logger)
        
        if not hosts:
            logger.error("No hosts to scan. Exiting.")
            sys.exit(1)
        
        # Step 2: Scan each host
        results = []
        for host in hosts:
            result = scan_host(host, ports, args, logger)
            results.append(result)
        
        scan_duration = time.time() - scan_start_time
        
        # Step 3: Display results
        display_results(results, logger)
        
        # Step 4: Export results (if requested)
        if args.output:
            metadata = {
                'timestamp': datetime.now().isoformat(),
                'target': target,
                'ports_scanned': args.ports,
                'scan_duration': round(scan_duration, 2),
                'hosts_discovered': len(results),
                'total_ports_scanned': sum(r['total_ports_scanned'] for r in results),
                'open_ports_found': sum(len(r['open_ports']) for r in results)
            }
            
            export_json(results, args.output, metadata, logger)
            export_csv(results, args.output, logger)
        
        # Log scan complete
        log_scan_complete(
            logger,
            duration=scan_duration,
            hosts_found=len(results),
            ports_scanned=sum(r['total_ports_scanned'] for r in results),
            open_ports=sum(len(r['open_ports']) for r in results)
        )
        
        print(f"\n{Fore.GREEN}{Style.BRIGHT}✓ Scan completed successfully!{Style.RESET_ALL}\n")
        
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Scan interrupted by user.{Style.RESET_ALL}")
        logger.warning("Scan interrupted by user")
        sys.exit(0)
    
    except Exception as e:
        print(f"\n{Fore.RED}Error: {e}{Style.RESET_ALL}\n")
        logger.error(f"Scan failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
