"""
ARP Scanner Module

Performs ARP-based host discovery on local network segments.
"""

import logging
from typing import List, Dict
from scapy.all import Ether, ARP, srp
from scanner.packet_utils import craft_arp_request


class ARPScanner:
    """
    ARP-based network scanner for host discovery.
    
    Uses ARP (Address Resolution Protocol) to discover live hosts on
    the local network segment. ARP operates at layer 2 (data link layer)
    and is very reliable for local network discovery.
    """
    
    def __init__(self, logger: logging.Logger = None):
        """
        Initialize ARP scanner.
        
        Args:
            logger: Logger instance for output
        """
        self.logger = logger or logging.getLogger(__name__)
    
    def scan(self, target_subnet: str, timeout: float = 2.0) -> List[Dict[str, str]]:
        """
        Scan a subnet for live hosts using ARP requests.
        
        Process:
            1. Craft ARP "who-has" requests for all IPs in subnet
            2. Broadcast requests on local network
            3. Collect ARP replies from live hosts
            4. Extract IP and MAC addresses from replies
        
        Args:
            target_subnet: Subnet in CIDR notation (e.g., "192.168.1.0/24")
            timeout: Time to wait for responses in seconds
            
        Returns:
            List of dictionaries containing IP and MAC addresses:
            [
                {'ip': '192.168.1.1', 'mac': '00:11:22:33:44:55'},
                {'ip': '192.168.1.10', 'mac': 'AA:BB:CC:DD:EE:FF'},
                ...
            ]
            
        Example:
            >>> scanner = ARPScanner()
            >>> hosts = scanner.scan("192.168.1.0/24", timeout=2)
            >>> print(f"Found {len(hosts)} hosts")
        """
        self.logger.info(f"Starting ARP scan of {target_subnet}")
        
        # Craft ARP request packet
        # pdst (packet destination) can be a subnet in CIDR notation
        # Scapy will automatically generate requests for all IPs in the range
        arp_request = ARP(pdst=target_subnet)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast MAC
        packet = broadcast / arp_request
        
        self.logger.debug(f"Sending ARP requests with timeout={timeout}s")
        
        # Send packet and receive responses
        # srp() = Send and Receive at layer 2 (Ethernet)
        # Returns tuple: (answered, unanswered)
        answered, unanswered = srp(
            packet,
            timeout=timeout,
            verbose=False,  # Suppress Scapy output
            retry=1  # Retry once if no response
        )
        
        # Parse responses
        hosts = self._parse_responses(answered)
        
        self.logger.info(f"ARP scan complete: {len(hosts)} hosts discovered")
        
        return hosts
    
    def _parse_responses(self, answered_packets) -> List[Dict[str, str]]:
        """
        Parse ARP responses to extract host information.
        
        Args:
            answered_packets: List of (sent, received) packet pairs from srp()
            
        Returns:
            List of dictionaries with IP and MAC addresses
        """
        hosts = []
        
        for sent, received in answered_packets:
            # Extract IP and MAC from ARP reply
            # psrc = packet source (IP address)
            # hwsrc = hardware source (MAC address)
            host_info = {
                'ip': received.psrc,
                'mac': received.hwsrc
            }
            hosts.append(host_info)
            
            self.logger.debug(f"Discovered: {host_info['ip']} ({host_info['mac']})")
        
        return hosts
    
    def scan_single_ip(self, target_ip: str, timeout: float = 2.0) -> Dict[str, str]:
        """
        Scan a single IP address for ARP response.
        
        Args:
            target_ip: Single IP address to scan
            timeout: Time to wait for response in seconds
            
        Returns:
            Dictionary with IP and MAC, or None if no response
            
        Example:
            >>> scanner = ARPScanner()
            >>> host = scanner.scan_single_ip("192.168.1.1")
            >>> if host:
            >>>     print(f"Host found: {host['ip']} - {host['mac']}")
        """
        results = self.scan(target_ip, timeout)
        return results[0] if results else None


if __name__ == "__main__":
    # Test the ARP scanner
    import sys
    from utils.logger import setup_logger
    
    print("ARP Scanner Test")
    print("="*70)
    print("Note: This test requires root privileges and will scan your local network.")
    print("Press Ctrl+C to cancel, or Enter to continue...")
    
    try:
        input()
    except KeyboardInterrupt:
        print("\nTest cancelled.")
        sys.exit(0)
    
    # Setup logger
    logger = setup_logger(verbose=True)
    
    # Create scanner
    scanner = ARPScanner(logger=logger)
    
    # Test single IP scan
    print("\n1. Testing single IP scan (127.0.0.1):")
    result = scanner.scan_single_ip("127.0.0.1", timeout=1)
    if result:
        print(f"   Found: {result}")
    else:
        print("   No response (expected for localhost)")
    
    # Test subnet scan (use a small range for testing)
    print("\n2. Testing subnet scan (192.168.1.0/29 - only 8 IPs):")
    print("   Note: Adjust subnet to match your network if needed")
    results = scanner.scan("192.168.1.0/29", timeout=2)
    print(f"   Found {len(results)} hosts:")
    for host in results:
        print(f"     - {host['ip']:15s} {host['mac']}")
    
    print("\n✅ ARP scanner tests completed!")
