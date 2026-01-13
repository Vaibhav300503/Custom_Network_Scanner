"""
TCP SYN Scanner Module

Performs TCP SYN (half-open) port scanning with multithreading support.
"""

import logging
import random
import time
from typing import List, Dict
from concurrent.futures import ThreadPoolExecutor, as_completed
from scapy.all import IP, TCP, sr1, send
from scanner.packet_utils import (
    craft_syn_packet,
    analyze_tcp_response,
    send_rst,
    extract_ttl,
    randomize_source_port
)


class SYNScanner:
    """
    TCP SYN port scanner with multithreading and rate limiting.
    
    Performs "half-open" scanning by sending SYN packets and analyzing
    responses without completing the TCP three-way handshake.
    """
    
    def __init__(self, threads: int = 10, logger: logging.Logger = None):
        """
        Initialize SYN scanner.
        
        Args:
            threads: Number of concurrent threads for scanning
            logger: Logger instance for output
        """
        self.threads = threads
        self.logger = logger or logging.getLogger(__name__)
    
    def scan(self, target_ip: str, ports: List[int], 
             timeout: float = 1.0, delay: float = 0.0) -> Dict[int, Dict]:
        """
        Scan multiple ports on a target host.
        
        Uses multithreading to scan ports concurrently for better performance.
        Implements rate limiting with configurable delay and jitter.
        
        Args:
            target_ip: Target IP address
            ports: List of port numbers to scan
            timeout: Response timeout per port in seconds
            delay: Delay between packets in seconds (0 = no delay)
            
        Returns:
            Dictionary mapping port numbers to scan results:
            {
                80: {'state': 'open', 'ttl': 64, 'service': 'HTTP'},
                443: {'state': 'open', 'ttl': 64, 'service': 'HTTPS'},
                22: {'state': 'closed', 'ttl': None, 'service': 'SSH'},
                ...
            }
            
        Example:
            >>> scanner = SYNScanner(threads=10)
            >>> results = scanner.scan("192.168.1.1", [22, 80, 443], timeout=1)
            >>> for port, info in results.items():
            >>>     if info['state'] == 'open':
            >>>         print(f"Port {port} is open")
        """
        self.logger.info(
            f"Starting SYN scan of {target_ip} "
            f"({len(ports)} ports, {self.threads} threads)"
        )
        
        results = {}
        scan_start = time.time()
        
        # Use ThreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit all scan tasks
            future_to_port = {
                executor.submit(
                    self._scan_port, 
                    target_ip, 
                    port, 
                    timeout
                ): port
                for port in ports
            }
            
            # Collect results as they complete
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                
                try:
                    result = future.result()
                    results[port] = result
                    
                    # Log open ports immediately
                    if result['state'] == 'open':
                        self.logger.info(
                            f"  {target_ip}:{port} - OPEN ({result.get('service', 'Unknown')})"
                        )
                    else:
                        self.logger.debug(
                            f"  {target_ip}:{port} - {result['state'].upper()}"
                        )
                    
                except Exception as e:
                    self.logger.error(f"Error scanning port {port}: {e}")
                    results[port] = {
                        'state': 'error',
                        'ttl': None,
                        'service': None
                    }
                
                # Rate limiting with jitter
                if delay > 0:
                    # Add random jitter (±20%) to avoid pattern detection
                    jitter = random.uniform(-0.2, 0.2)
                    actual_delay = delay * (1 + jitter)
                    time.sleep(actual_delay)
        
        scan_duration = time.time() - scan_start
        open_count = sum(1 for r in results.values() if r['state'] == 'open')
        
        self.logger.info(
            f"SYN scan complete: {open_count}/{len(ports)} ports open "
            f"(duration: {scan_duration:.2f}s)"
        )
        
        return results
    
    def _scan_port(self, target_ip: str, port: int, timeout: float) -> Dict:
        """
        Scan a single port on the target.
        
        Process:
            1. Craft and send TCP SYN packet
            2. Wait for response (SYN+ACK, RST, or timeout)
            3. Analyze response to determine port state
            4. If open, send RST to close half-open connection
            5. Extract TTL for OS fingerprinting
        
        Args:
            target_ip: Target IP address
            port: Port number to scan
            timeout: Response timeout in seconds
            
        Returns:
            Dictionary with scan results:
            {
                'state': 'open'|'closed'|'filtered',
                'ttl': <int or None>,
                'service': <service name or None>
            }
        """
        # Craft SYN packet with random source port
        src_port = randomize_source_port()
        packet = craft_syn_packet(target_ip, port, src_port)
        
        # Send packet and wait for single response
        # sr1() = Send and Receive 1 packet
        response = sr1(packet, timeout=timeout, verbose=False)
        
        # Analyze response
        state = analyze_tcp_response(response)
        ttl = extract_ttl(response)
        
        # If port is open, send RST to close the connection
        if state == 'open' and response:
            # Extract sequence number from response
            # We need to send RST with seq = ack from SYN+ACK
            seq = response[TCP].ack
            send_rst(target_ip, port, src_port, seq)
        
        return {
            'state': state,
            'ttl': ttl,
            'service': None  # Will be filled in by main.py
        }
    
    def scan_top_ports(self, target_ip: str, count: int = 100, 
                       timeout: float = 1.0, delay: float = 0.0) -> Dict[int, Dict]:
        """
        Scan the most common ports on a target.
        
        Args:
            target_ip: Target IP address
            count: Number of top ports to scan (default: 100)
            timeout: Response timeout per port
            delay: Delay between packets
            
        Returns:
            Dictionary of scan results
        """
        # Top 100 most common ports (Nmap default)
        top_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
            143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
            # Add more common ports...
            20, 69, 161, 162, 389, 636, 1433, 1521, 5432, 6379,
            8000, 8443, 8888, 9200, 27017, 5672, 1883, 9092, 6443, 2375,
            2376, 3000, 9090, 9100, 137, 138, 2049, 5060, 5061, 873,
            1194, 4444, 5000, 5001, 6000, 6667, 7001, 9000, 9999, 11211,
            # Web services
            81, 82, 83, 84, 85, 8001, 8002, 8008, 8081, 8082,
            # Databases
            1434, 3050, 5984, 7000, 7001, 9042, 50000,
            # Remote access
            5901, 5902, 5903, 5904, 5905,
            # Application servers
            4848, 7070, 9043, 9060, 9080, 9081,
            # Other
            512, 513, 514, 515, 548, 554, 587, 631, 646, 1080,
        ][:count]
        
        return self.scan(target_ip, top_ports, timeout, delay)


if __name__ == "__main__":
    # Test the SYN scanner
    import sys
    from utils.logger import setup_logger
    
    print("SYN Scanner Test")
    print("="*70)
    print("Note: This test requires root privileges.")
    print("It will scan localhost (127.0.0.1) on common ports.")
    print("Press Ctrl+C to cancel, or Enter to continue...")
    
    try:
        input()
    except KeyboardInterrupt:
        print("\nTest cancelled.")
        sys.exit(0)
    
    # Setup logger
    logger = setup_logger(verbose=True)
    
    # Create scanner
    scanner = SYNScanner(threads=5, logger=logger)
    
    # Test scanning localhost
    print("\nScanning localhost (127.0.0.1) on common ports...")
    test_ports = [22, 80, 443, 3306, 8080]
    
    results = scanner.scan("127.0.0.1", test_ports, timeout=1, delay=0.1)
    
    print("\nResults:")
    print("-" * 50)
    for port, info in sorted(results.items()):
        print(f"Port {port:5d}: {info['state']:10s} (TTL: {info['ttl']})")
    
    print("\n✅ SYN scanner tests completed!")
