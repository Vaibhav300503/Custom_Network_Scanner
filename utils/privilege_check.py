"""
Privilege and Environment Verification Module

This module ensures the scanner has the necessary permissions and
is running on a supported platform.
"""

import os
import platform
import sys


def check_platform() -> bool:
    """
    Verify the operating system is Unix-based (Linux or macOS).
    
    Returns:
        bool: True if platform is supported, False otherwise
    """
    current_os = platform.system()
    supported_platforms = ['Linux', 'Darwin']  # Darwin = macOS
    
    return current_os in supported_platforms


def check_root_privileges() -> bool:
    """
    Verify the script is running with root/sudo privileges.
    
    Raw socket access (required for Scapy) needs root privileges on Unix systems.
    
    Returns:
        bool: True if running as root (UID = 0), False otherwise
    """
    try:
        # os.geteuid() returns effective user ID
        # Root user has UID = 0
        return os.geteuid() == 0
    except AttributeError:
        # os.geteuid() doesn't exist on Windows
        return False


def verify_environment() -> None:
    """
    Perform all environment checks and exit with clear error messages if any fail.
    
    Checks:
        1. Platform compatibility (Linux/macOS only)
        2. Root privileges (required for raw sockets)
    
    Raises:
        SystemExit: If any check fails, exits with status code 1
    """
    # Check platform
    if not check_platform():
        current_os = platform.system()
        print("\n" + "="*70)
        print("❌ PLATFORM NOT SUPPORTED")
        print("="*70)
        print(f"Current OS: {current_os}")
        print("\nThis scanner requires a Unix-based operating system (Linux or macOS).")
        print("\nOptions for Windows users:")
        print("  1. Use WSL2 (Windows Subsystem for Linux) - Recommended")
        print("  2. Use a Linux virtual machine (VirtualBox, VMware)")
        print("  3. Use a cloud Linux instance")
        print("="*70 + "\n")
        sys.exit(1)
    
    # Check root privileges
    if not check_root_privileges():
        print("\n" + "="*70)
        print("❌ INSUFFICIENT PRIVILEGES")
        print("="*70)
        print("This scanner requires root privileges to craft raw packets.")
        print("\nSolution:")
        print("  Run with sudo: sudo python main.py [arguments]")
        print("\nExample:")
        print("  sudo python main.py --target 192.168.1.0/24 --ports 1-1000")
        print("="*70 + "\n")
        sys.exit(1)
    
    print("✅ Environment checks passed (Platform: {}, Privileges: root)".format(
        platform.system()
    ))


if __name__ == "__main__":
    # Test the module
    print("Testing privilege checks...")
    verify_environment()
    print("All checks passed!")
