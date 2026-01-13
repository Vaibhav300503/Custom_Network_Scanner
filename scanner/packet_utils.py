"""
Packet Utilities Module

Helper functions for crafting and analyzing network packets using Scapy.
"""

import random
from typing import Optional, Tuple
from scapy.all import Ether, ARP, IP, TCP, send
from scapy.packet import Packet


def craft_arp_request(target_ip: str) -> Packet:
    """
    Craft an ARP request packet for host discovery.
    
    ARP (Address Resolution Protocol) is used to map IP addresses to MAC addresses
    on the local network segment.
    
    Args:
        target_ip: Target IP address to query
        
    Returns:
        Packet: Scapy packet ready to send (Ethernet/ARP)
        
    Example:
        >>> packet = craft_arp_request("192.168.1.1")
        >>> packet.show()
    """
    # Ethernet layer - broadcast to all devices
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # ARP layer - "who has" request
    arp = ARP(pdst=target_ip)
    
    # Stack the layers (Ethernet / ARP)
    packet = ether / arp
    
    return packet


def craft_syn_packet(target_ip: str, target_port: int, 
                     src_port: Optional[int] = None) -> Packet:
    """
    Craft a TCP SYN packet for port scanning.
    
    TCP SYN packets are used for "half-open" scanning. We send a SYN,
    analyze the response, and send RST to avoid completing the handshake.
    
    Args:
        target_ip: Target IP address
        target_port: Target port number
        src_port: Source port (randomized if not specified)
        
    Returns:
        Packet: Scapy packet ready to send (IP/TCP)
        
    Example:
        >>> packet = craft_syn_packet("192.168.1.1", 80)
        >>> packet.show()
    """
    # Randomize source port if not specified (stealth technique)
    if src_port is None:
        src_port = random.randint(1024, 65535)
    
    # IP layer
    ip = IP(dst=target_ip)
    
    # TCP layer with SYN flag
    # flags="S" means SYN flag is set
    # seq is randomized for additional stealth
    tcp = TCP(
        sport=src_port,
        dport=target_port,
        flags="S",
        seq=random.randint(0, 2**32 - 1)
    )
    
    # Stack the layers (IP / TCP)
    packet = ip / tcp
    
    return packet


def analyze_tcp_response(packet: Optional[Packet]) -> str:
    """
    Analyze TCP response to determine port state.
    
    Port states:
        - "open": SYN+ACK received (flags = 0x12)
        - "closed": RST+ACK received (flags = 0x14)
        - "filtered": No response (firewall blocking)
    
    Args:
        packet: Response packet from target (or None if timeout)
        
    Returns:
        str: Port state ("open", "closed", or "filtered")
        
    Example:
        >>> response = sr1(syn_packet, timeout=1)
        >>> state = analyze_tcp_response(response)
    """
    if packet is None:
        # No response - likely filtered by firewall
        return "filtered"
    
    if packet.haslayer(TCP):
        # Extract TCP flags
        flags = packet[TCP].flags
        
        # 0x12 = SYN+ACK (binary: 010010)
        # This means port is open and service is listening
        if flags == 0x12:
            return "open"
        
        # 0x14 = RST+ACK (binary: 010100)
        # This means port is closed (no service listening)
        elif flags == 0x14:
            return "closed"
    
    # Unknown response
    return "unknown"


def send_rst(target_ip: str, target_port: int, src_port: int, seq: int) -> None:
    """
    Send a TCP RST packet to close a half-open connection.
    
    After receiving SYN+ACK, we send RST instead of ACK to avoid
    completing the three-way handshake. This is the "half-open" technique.
    
    Args:
        target_ip: Target IP address
        target_port: Target port number
        src_port: Source port (must match original SYN)
        seq: Sequence number (should be ack from SYN+ACK response)
        
    Example:
        >>> send_rst("192.168.1.1", 80, 45231, 1234567891)
    """
    # Craft RST packet
    ip = IP(dst=target_ip)
    tcp = TCP(
        sport=src_port,
        dport=target_port,
        flags="R",  # RST flag
        seq=seq
    )
    
    packet = ip / tcp
    
    # Send without waiting for response
    send(packet, verbose=False)


def extract_ttl(packet: Optional[Packet]) -> Optional[int]:
    """
    Extract TTL (Time To Live) value from IP packet.
    
    TTL is used for basic OS fingerprinting:
        - Linux/Unix: typically 64
        - Windows: typically 128
        - Cisco/Network devices: typically 255
    
    Args:
        packet: IP packet
        
    Returns:
        Optional[int]: TTL value, or None if not available
        
    Example:
        >>> ttl = extract_ttl(response_packet)
        >>> if ttl:
        >>>     print(f"TTL: {ttl}")
    """
    if packet and packet.haslayer(IP):
        return packet[IP].ttl
    return None


def extract_window_size(packet: Optional[Packet]) -> Optional[int]:
    """
    Extract TCP window size from packet.
    
    Window size can be used for OS fingerprinting as different
    operating systems use different default values.
    
    Args:
        packet: TCP packet
        
    Returns:
        Optional[int]: Window size, or None if not available
        
    Example:
        >>> window = extract_window_size(response_packet)
        >>> if window:
        >>>     print(f"Window size: {window}")
    """
    if packet and packet.haslayer(TCP):
        return packet[TCP].window
    return None


def randomize_source_port() -> int:
    """
    Generate a random source port in the ephemeral range.
    
    Ephemeral ports (1024-65535) are used for client-side connections.
    Randomizing helps avoid detection patterns.
    
    Returns:
        int: Random port number between 1024 and 65535
        
    Example:
        >>> port = randomize_source_port()
        >>> print(port)
        45231
    """
    return random.randint(1024, 65535)


if __name__ == "__main__":
    # Test packet crafting
    print("Testing packet utilities...\n")
    
    # Test ARP request
    print("1. ARP Request Packet:")
    arp_packet = craft_arp_request("192.168.1.1")
    print(f"   Destination MAC: {arp_packet[Ether].dst}")
    print(f"   Target IP: {arp_packet[ARP].pdst}")
    
    # Test SYN packet
    print("\n2. TCP SYN Packet:")
    syn_packet = craft_syn_packet("192.168.1.1", 80)
    print(f"   Destination IP: {syn_packet[IP].dst}")
    print(f"   Destination Port: {syn_packet[TCP].dport}")
    print(f"   Flags: {syn_packet[TCP].flags}")
    
    # Test source port randomization
    print("\n3. Random Source Ports:")
    for i in range(5):
        print(f"   Port {i+1}: {randomize_source_port()}")
    
    print("\n✅ Packet utility tests completed!")
