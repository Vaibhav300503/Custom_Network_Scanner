"""
Input Validation Module

Validates and parses user inputs including IP addresses, subnets, ports, and timeouts.
"""

import ipaddress
import re
from typing import List, Union


def validate_ip(ip: str) -> bool:
    """
    Validate an IPv4 address.
    
    Args:
        ip: IP address string to validate
        
    Returns:
        bool: True if valid IPv4 address, False otherwise
        
    Examples:
        >>> validate_ip("192.168.1.1")
        True
        >>> validate_ip("999.999.999.999")
        False
    """
    try:
        ipaddress.IPv4Address(ip)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def validate_subnet(subnet: str) -> bool:
    """
    Validate a subnet in CIDR notation.
    
    Args:
        subnet: Subnet string in CIDR notation (e.g., "192.168.1.0/24")
        
    Returns:
        bool: True if valid subnet, False otherwise
        
    Examples:
        >>> validate_subnet("192.168.1.0/24")
        True
        >>> validate_subnet("192.168.1.0/33")
        False
    """
    try:
        ipaddress.IPv4Network(subnet, strict=False)
        return True
    except (ipaddress.AddressValueError, ValueError, ipaddress.NetmaskValueError):
        return False


def validate_target(target: str) -> str:
    """
    Validate target is either a valid IP or subnet.
    
    Args:
        target: IP address or subnet in CIDR notation
        
    Returns:
        str: The validated target
        
    Raises:
        ValueError: If target is neither a valid IP nor subnet
        
    Examples:
        >>> validate_target("192.168.1.1")
        '192.168.1.1'
        >>> validate_target("192.168.1.0/24")
        '192.168.1.0/24'
    """
    if validate_ip(target):
        return target
    elif validate_subnet(target):
        return target
    else:
        raise ValueError(
            f"Invalid target: {target}\n"
            "Target must be either:\n"
            "  - A valid IPv4 address (e.g., 192.168.1.1)\n"
            "  - A valid subnet in CIDR notation (e.g., 192.168.1.0/24)"
        )


def parse_ports(port_string: str) -> List[int]:
    """
    Parse port specification into a list of port numbers.
    
    Supports multiple formats:
        - Single port: "80"
        - Range: "1-1000"
        - List: "22,80,443"
        - Mixed: "22,80-100,443,8000-9000"
    
    Args:
        port_string: Port specification string
        
    Returns:
        List[int]: Sorted list of unique port numbers
        
    Raises:
        ValueError: If port specification is invalid or contains invalid port numbers
        
    Examples:
        >>> parse_ports("80")
        [80]
        >>> parse_ports("22,80,443")
        [22, 80, 443]
        >>> parse_ports("1-5")
        [1, 2, 3, 4, 5]
        >>> parse_ports("22,80-82,443")
        [22, 80, 81, 82, 443]
    """
    ports = set()  # Use set to avoid duplicates
    
    # Split by comma for multiple specifications
    parts = port_string.split(',')
    
    for part in parts:
        part = part.strip()
        
        # Check if it's a range (contains hyphen)
        if '-' in part:
            try:
                start, end = part.split('-')
                start, end = int(start.strip()), int(end.strip())
                
                # Validate port range
                if start < 1 or end > 65535:
                    raise ValueError(
                        f"Port range {start}-{end} is invalid. "
                        "Ports must be between 1 and 65535."
                    )
                if start > end:
                    raise ValueError(
                        f"Invalid port range: {start}-{end}. "
                        "Start port must be less than or equal to end port."
                    )
                
                # Add all ports in range
                ports.update(range(start, end + 1))
                
            except ValueError as e:
                if "invalid literal" in str(e):
                    raise ValueError(f"Invalid port range format: {part}")
                raise
        else:
            # Single port
            try:
                port = int(part)
                if port < 1 or port > 65535:
                    raise ValueError(
                        f"Port {port} is invalid. "
                        "Ports must be between 1 and 65535."
                    )
                ports.add(port)
            except ValueError:
                raise ValueError(f"Invalid port number: {part}")
    
    if not ports:
        raise ValueError("No valid ports specified")
    
    return sorted(list(ports))


def validate_timeout(timeout: Union[int, float]) -> float:
    """
    Validate timeout value.
    
    Args:
        timeout: Timeout value in seconds
        
    Returns:
        float: Validated timeout value
        
    Raises:
        ValueError: If timeout is not positive
        
    Examples:
        >>> validate_timeout(1.5)
        1.5
        >>> validate_timeout(0)
        Traceback (most recent call last):
        ...
        ValueError: Timeout must be positive (got: 0)
    """
    try:
        timeout = float(timeout)
        if timeout <= 0:
            raise ValueError(f"Timeout must be positive (got: {timeout})")
        return timeout
    except (TypeError, ValueError) as e:
        raise ValueError(f"Invalid timeout value: {timeout}")


def validate_delay(delay: Union[int, float]) -> float:
    """
    Validate delay value.
    
    Args:
        delay: Delay value in seconds
        
    Returns:
        float: Validated delay value
        
    Raises:
        ValueError: If delay is negative
        
    Examples:
        >>> validate_delay(0.5)
        0.5
        >>> validate_delay(0)
        0.0
    """
    try:
        delay = float(delay)
        if delay < 0:
            raise ValueError(f"Delay cannot be negative (got: {delay})")
        return delay
    except (TypeError, ValueError) as e:
        raise ValueError(f"Invalid delay value: {delay}")


def validate_threads(threads: int) -> int:
    """
    Validate thread count.
    
    Args:
        threads: Number of threads
        
    Returns:
        int: Validated thread count
        
    Raises:
        ValueError: If thread count is not positive
        
    Examples:
        >>> validate_threads(10)
        10
        >>> validate_threads(0)
        Traceback (most recent call last):
        ...
        ValueError: Thread count must be positive (got: 0)
    """
    try:
        threads = int(threads)
        if threads <= 0:
            raise ValueError(f"Thread count must be positive (got: {threads})")
        if threads > 200:
            raise ValueError(
                f"Thread count {threads} is too high. "
                "Maximum recommended: 200 (consider network impact)"
            )
        return threads
    except (TypeError, ValueError) as e:
        if "invalid literal" in str(e):
            raise ValueError(f"Invalid thread count: {threads}")
        raise


if __name__ == "__main__":
    # Test the module
    print("Testing validation functions...")
    
    # Test IP validation
    assert validate_ip("192.168.1.1") == True
    assert validate_ip("999.999.999.999") == False
    
    # Test subnet validation
    assert validate_subnet("192.168.1.0/24") == True
    assert validate_subnet("192.168.1.0/33") == False
    
    # Test port parsing
    assert parse_ports("80") == [80]
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]
    assert parse_ports("22,80-82,443") == [22, 80, 81, 82, 443]
    
    print("✅ All validation tests passed!")
