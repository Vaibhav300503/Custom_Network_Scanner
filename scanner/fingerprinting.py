"""
OS Fingerprinting and Service Identification Module

Provides basic OS detection and service identification capabilities.
"""

import socket
from typing import Optional


def guess_os_from_ttl(ttl: int) -> str:
    """
    Perform basic OS fingerprinting based on TTL (Time To Live) value.
    
    Different operating systems use different default TTL values:
        - Linux/Unix: 64
        - Windows: 128
        - Cisco/Network devices: 255
    
    Note: TTL decreases by 1 for each router hop, so we check ranges
    rather than exact values.
    
    Args:
        ttl: TTL value from IP packet
        
    Returns:
        str: Guessed operating system family
        
    Examples:
        >>> guess_os_from_ttl(64)
        'Linux/Unix'
        >>> guess_os_from_ttl(128)
        'Windows'
        >>> guess_os_from_ttl(255)
        'Cisco/Network Device'
    """
    # Account for router hops (TTL decreases by 1 per hop)
    # Most networks have < 10 hops, so we use ranges
    
    if 60 <= ttl <= 64:
        return "Linux/Unix"
    elif 120 <= ttl <= 128:
        return "Windows"
    elif 250 <= ttl <= 255:
        return "Cisco/Network Device"
    elif 30 <= ttl <= 64:
        return "Linux/Unix (distant)"
    elif 100 <= ttl <= 128:
        return "Windows (distant)"
    else:
        return f"Unknown (TTL: {ttl})"


def identify_service(port: int) -> str:
    """
    Map port number to common service name.
    
    Uses IANA (Internet Assigned Numbers Authority) port registry
    for well-known and registered ports.
    
    Args:
        port: Port number (1-65535)
        
    Returns:
        str: Service name or "Unknown"
        
    Examples:
        >>> identify_service(22)
        'SSH'
        >>> identify_service(80)
        'HTTP'
        >>> identify_service(99999)
        'Unknown'
    """
    # Dictionary of common ports and their services
    # Organized by category for maintainability
    
    services = {
        # File Transfer
        20: "FTP-Data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        69: "TFTP",
        
        # Email
        25: "SMTP",
        110: "POP3",
        143: "IMAP",
        465: "SMTPS",
        587: "SMTP-Submission",
        993: "IMAPS",
        995: "POP3S",
        
        # Web
        80: "HTTP",
        443: "HTTPS",
        8000: "HTTP-Alt",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt",
        8888: "HTTP-Alt",
        
        # DNS
        53: "DNS",
        
        # Network Services
        67: "DHCP-Server",
        68: "DHCP-Client",
        123: "NTP",
        161: "SNMP",
        162: "SNMP-Trap",
        389: "LDAP",
        636: "LDAPS",
        
        # Database
        1433: "MS-SQL",
        1521: "Oracle",
        3306: "MySQL",
        5432: "PostgreSQL",
        5984: "CouchDB",
        6379: "Redis",
        9200: "Elasticsearch",
        27017: "MongoDB",
        
        # Remote Access
        3389: "RDP",
        5900: "VNC",
        5901: "VNC-1",
        5902: "VNC-2",
        
        # Application Servers
        8009: "Apache-JServ",
        8081: "HTTP-Alt",
        9090: "WebSphere",
        
        # Messaging
        1883: "MQTT",
        5672: "AMQP",
        9092: "Kafka",
        
        # Version Control
        9418: "Git",
        
        # Container/Orchestration
        2375: "Docker",
        2376: "Docker-TLS",
        6443: "Kubernetes-API",
        10250: "Kubelet",
        
        # Monitoring
        3000: "Grafana",
        9090: "Prometheus",
        9100: "Node-Exporter",
        
        # File Sharing
        137: "NetBIOS-NS",
        138: "NetBIOS-DGM",
        139: "NetBIOS-SSN",
        445: "SMB",
        2049: "NFS",
        
        # VoIP
        5060: "SIP",
        5061: "SIP-TLS",
        
        # Gaming
        25565: "Minecraft",
        27015: "Source-Engine",
        
        # Proxy/VPN
        1080: "SOCKS",
        3128: "Squid",
        8118: "Privoxy",
        
        # Other Common Services
        111: "RPC",
        135: "MS-RPC",
        179: "BGP",
        514: "Syslog",
        873: "Rsync",
        1194: "OpenVPN",
        1723: "PPTP",
        4444: "Metasploit",
        5000: "UPnP",
        5001: "Iperf",
        6000: "X11",
        6667: "IRC",
        7001: "WebLogic",
        9000: "SonarQube",
        9999: "Urchin",
        11211: "Memcached",
    }
    
    return services.get(port, "Unknown")


def reverse_dns_lookup(ip: str) -> Optional[str]:
    """
    Perform reverse DNS lookup to get hostname from IP address.
    
    Queries DNS for PTR (pointer) records to resolve IP to hostname.
    This can provide useful context about the device (e.g., "router.local",
    "printer-hp.local", "server-01.corp.com").
    
    Args:
        ip: IP address to lookup
        
    Returns:
        Optional[str]: Hostname if found, None otherwise
        
    Examples:
        >>> hostname = reverse_dns_lookup("8.8.8.8")
        >>> print(hostname)
        'dns.google'
    """
    try:
        # socket.gethostbyaddr() performs reverse DNS lookup
        # Returns tuple: (hostname, aliaslist, ipaddrlist)
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, socket.timeout):
        # herror: host not found
        # gaierror: address-related error
        # timeout: lookup timed out
        return None


def get_service_category(port: int) -> str:
    """
    Categorize service by port number.
    
    Args:
        port: Port number
        
    Returns:
        str: Service category
        
    Examples:
        >>> get_service_category(80)
        'Web'
        >>> get_service_category(3306)
        'Database'
    """
    # Web services
    if port in [80, 443, 8000, 8080, 8443, 8888]:
        return "Web"
    
    # Database services
    elif port in [1433, 1521, 3306, 5432, 5984, 6379, 9200, 27017]:
        return "Database"
    
    # Email services
    elif port in [25, 110, 143, 465, 587, 993, 995]:
        return "Email"
    
    # Remote access
    elif port in [22, 23, 3389, 5900, 5901, 5902]:
        return "Remote Access"
    
    # File sharing
    elif port in [21, 137, 138, 139, 445, 2049]:
        return "File Sharing"
    
    # Network services
    elif port in [53, 67, 68, 123, 161, 162, 389, 636]:
        return "Network"
    
    else:
        return "Other"


if __name__ == "__main__":
    # Test fingerprinting functions
    print("Testing fingerprinting functions...\n")
    
    # Test OS detection
    print("1. OS Fingerprinting (TTL-based):")
    test_ttls = [64, 128, 255, 60, 125, 50]
    for ttl in test_ttls:
        print(f"   TTL {ttl:3d} → {guess_os_from_ttl(ttl)}")
    
    # Test service identification
    print("\n2. Service Identification:")
    test_ports = [22, 80, 443, 3306, 3389, 8080, 99999]
    for port in test_ports:
        service = identify_service(port)
        category = get_service_category(port)
        print(f"   Port {port:5d} → {service:20s} ({category})")
    
    # Test reverse DNS
    print("\n3. Reverse DNS Lookup:")
    print("   Testing with 8.8.8.8 (Google DNS)...")
    hostname = reverse_dns_lookup("8.8.8.8")
    if hostname:
        print(f"   Result: {hostname}")
    else:
        print("   Result: No hostname found")
    
    print("\n✅ Fingerprinting tests completed!")
