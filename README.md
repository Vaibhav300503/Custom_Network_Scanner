# Custom Network Scanner 🔍

A powerful, intermediate-level network reconnaissance tool built with Python and Scapy for authorized security testing and network analysis.

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)

## ⚠️ Legal Disclaimer

**FOR AUTHORIZED USE ONLY**

This tool is designed for educational purposes and authorized security testing only. Unauthorized network scanning is **illegal** in most jurisdictions and may violate:
- Computer Fraud and Abuse Act (CFAA) in the United States
- Computer Misuse Act in the United Kingdom
- Similar laws in other countries

**You must have explicit written permission to scan any network that you do not own.**

By using this tool, you agree to:
- Only scan networks you own or have written authorization to test
- Comply with all applicable local, state, and federal laws
- Accept full responsibility for your actions

The authors assume no liability for misuse or damage caused by this software.

---

## 🎯 Features

### Core Capabilities
- **ARP-based Host Discovery** - Identify live hosts on local networks
- **TCP SYN Port Scanning** - Perform stealthy half-open port scans
- **Service Identification** - Recognize common services on open ports
- **OS Fingerprinting** - Basic operating system detection via TTL analysis
- **MAC Address Mapping** - Track hardware addresses of discovered hosts
- **Reverse DNS Lookup** - Attempt hostname resolution

### Advanced Features
- **Multithreaded Scanning** - Concurrent port scanning for performance
- **Rate Limiting** - Configurable delays to prevent network flooding
- **Stealth Techniques** - Randomized source ports and scan jitter
- **Multiple Output Formats** - Terminal tables, JSON, and CSV exports
- **Comprehensive Logging** - Debug and audit trail capabilities
- **Privilege Verification** - Automatic root/environment checks

---

## 📋 Requirements

### System Requirements
- **Operating System**: Linux or macOS (Unix-based)
  - Windows users: Use WSL2 or a Linux VM
- **Python**: 3.8 or higher
- **Privileges**: Root/sudo access required

### Python Dependencies
```
scapy>=2.5.0
colorama>=0.4.6
tabulate>=0.9.0
```

---

## 🚀 Installation

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/Custom_Network_Scanner.git
cd Custom_Network_Scanner
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Verify Installation
```bash
sudo python main.py --help
```

---

## 💻 Usage

### Basic Syntax
```bash
sudo python main.py --target <IP/SUBNET> [OPTIONS]
```

### Common Examples

#### Scan a Single Host
```bash
# Scan common ports on a single IP
sudo python main.py --target 192.168.1.1 --ports 1-1000
```

#### Scan an Entire Subnet
```bash
# Discover all hosts on a /24 network and scan top ports
sudo python main.py --target 192.168.1.0/24 --ports 22,80,443,3306,8080
```

#### Fast Scan with Multiple Threads
```bash
# Aggressive scan with 50 concurrent threads
sudo python main.py --target 192.168.1.1 --ports 1-10000 --threads 50
```

#### Stealthy Scan with Delays
```bash
# Slow scan with delays to avoid detection
sudo python main.py --target 192.168.1.1 --ports 1-1000 --delay 0.5 --threads 5
```

#### Export Results
```bash
# Scan and export to JSON and CSV
sudo python main.py --target 192.168.1.0/24 --ports 1-1000 --output scan_results
# Creates: scan_results.json and scan_results.csv
```

### Command-Line Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--target` | `-t` | Target IP address or subnet (CIDR) | **Required** |
| `--ports` | `-p` | Ports to scan (single, range, or list) | `1-1000` |
| `--timeout` | | Response timeout in seconds | `1` |
| `--delay` | | Delay between packets (seconds) | `0` |
| `--threads` | | Number of concurrent threads | `10` |
| `--output` | `-o` | Output file prefix (generates .json and .csv) | None |
| `--verbose` | `-v` | Enable verbose output | `False` |
| `--quiet` | `-q` | Minimal output (errors only) | `False` |
| `--help` | `-h` | Show help message | |

### Port Specification Formats

```bash
# Single port
--ports 80

# Port range
--ports 1-1000

# Comma-separated list
--ports 22,80,443,3306

# Mixed format
--ports 22,80-100,443,8000-9000
```

---

## 📊 Output Examples

### Terminal Output
```
╔═══════════════╦══════╦═════════╦═══════════╦═════════════════════╗
║ IP Address    ║ Port ║ State   ║ Service   ║ OS Guess            ║
╠═══════════════╬══════╬═════════╬═══════════╬═════════════════════╣
║ 192.168.1.1   ║ 22   ║ open    ║ SSH       ║ Linux/Unix          ║
║ 192.168.1.1   ║ 80   ║ open    ║ HTTP      ║ Linux/Unix          ║
║ 192.168.1.1   ║ 443  ║ open    ║ HTTPS     ║ Linux/Unix          ║
╚═══════════════╩══════╩═════════╩═══════════╩═════════════════════╝

Scan Summary:
- Hosts discovered: 1
- Total ports scanned: 1000
- Open ports found: 3
- Scan duration: 12.34 seconds
```

### JSON Output
```json
{
  "scan_metadata": {
    "timestamp": "2026-01-13T10:49:02+05:30",
    "target": "192.168.1.1",
    "ports_scanned": "1-1000",
    "scan_duration": 12.34
  },
  "results": [
    {
      "ip": "192.168.1.1",
      "mac": "00:11:22:33:44:55",
      "hostname": "router.local",
      "os_guess": "Linux/Unix",
      "open_ports": [
        {"port": 22, "service": "SSH"},
        {"port": 80, "service": "HTTP"},
        {"port": 443, "service": "HTTPS"}
      ]
    }
  ]
}
```

---

## 🏗️ Architecture

```
Custom_Network_Scanner/
├── scanner/              # Core scanning modules
│   ├── arp_scanner.py   # ARP host discovery
│   ├── syn_scanner.py   # TCP SYN port scanning
│   ├── fingerprinting.py # OS/service identification
│   └── packet_utils.py  # Packet crafting utilities
│
├── utils/               # Helper utilities
│   ├── privilege_check.py # Root verification
│   ├── validation.py    # Input validation
│   └── logger.py        # Logging configuration
│
├── docs/                # Documentation
│   ├── FEATURES.md      # Detailed feature list
│   └── WORKING.md       # Technical internals
│
├── main.py              # CLI entry point
├── requirements.txt     # Dependencies
└── README.md           # This file
```

For detailed technical documentation, see:
- [FEATURES.md](docs/FEATURES.md) - Complete feature breakdown
- [WORKING.md](docs/WORKING.md) - How it works under the hood

---

## 🔧 How It Works

### 1. Host Discovery (ARP Scanning)
- Broadcasts ARP "who-has" requests to the target subnet
- Collects ARP replies to identify live hosts
- Builds MAC-to-IP mapping table

### 2. Port Scanning (TCP SYN)
- Crafts raw TCP SYN packets using Scapy
- Sends packets to target ports
- Analyzes responses:
  - **SYN+ACK** → Port is open
  - **RST** → Port is closed
  - **No response** → Port is filtered
- Sends RST packets to cleanly close half-open connections

### 3. Intelligence Gathering
- Extracts TTL values for OS fingerprinting
- Maps port numbers to common services
- Performs reverse DNS lookups
- Analyzes TCP window sizes

### 4. Reporting
- Aggregates scan results
- Formats output for terminal display
- Exports to JSON and CSV formats

---

## 🎓 Educational Value

This project demonstrates:
- **Network Protocols**: ARP, TCP/IP, DNS
- **Packet Crafting**: Raw socket programming with Scapy
- **Concurrency**: Multithreading for performance
- **Security Concepts**: Stealth scanning, fingerprinting
- **Software Design**: Modular architecture, clean code
- **CLI Development**: Professional argument parsing and UX

---

## ⚡ Performance Tips

### Fast Scanning
```bash
# Maximum speed (may be noisy)
sudo python main.py --target 192.168.1.0/24 --threads 100 --timeout 0.5
```

### Stealthy Scanning
```bash
# Slow and quiet (harder to detect)
sudo python main.py --target 192.168.1.1 --threads 3 --delay 1 --timeout 2
```

### Balanced Approach
```bash
# Good balance of speed and stealth
sudo python main.py --target 192.168.1.1 --threads 10 --delay 0.1
```

---

## 🐛 Troubleshooting

### "Permission denied" Error
```bash
# Solution: Run with sudo
sudo python main.py --target 192.168.1.1
```

### "Platform not supported" Error
- This tool requires Linux or macOS
- Windows users: Install WSL2 or use a Linux VM

### No Hosts Discovered
- Ensure you're on the same network segment (ARP is layer 2)
- Check firewall rules on target hosts
- Verify subnet notation (e.g., 192.168.1.0/24)

### Scapy Import Errors
```bash
# Reinstall Scapy
pip install --upgrade scapy
```

---

## 🔒 Security & Ethics

### Responsible Use
- **Always get permission** before scanning
- **Document authorization** in writing
- **Limit scope** to authorized targets only
- **Respect privacy** and data protection laws

### Detection Avoidance (For Authorized Testing)
- Use `--delay` to slow down scans
- Reduce `--threads` to minimize traffic spikes
- Scan during maintenance windows
- Coordinate with network administrators

---

## 🚧 Limitations

- **Local Network Only**: ARP scanning requires layer 2 access
- **IPv4 Only**: IPv6 not currently supported
- **Basic Fingerprinting**: Not as sophisticated as Nmap
- **No Firewall Evasion**: Basic scanner, not designed to bypass IDS/IPS
- **Unix-based Systems**: Requires Linux/macOS (or WSL)

---

## 🛣️ Future Enhancements

- [ ] IPv6 support
- [ ] UDP port scanning
- [ ] Service version detection
- [ ] Advanced OS fingerprinting
- [ ] Firewall/IDS evasion techniques
- [ ] Web-based dashboard
- [ ] Scan scheduling and automation
- [ ] Integration with vulnerability databases

---

## 📚 Learning Resources

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [TCP/IP Illustrated](https://en.wikipedia.org/wiki/TCP/IP_Illustrated)
- [Nmap Network Scanning](https://nmap.org/book/)
- [Python Networking Programming](https://realpython.com/python-sockets/)

---

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

---

## 👤 Author

**Vaibhav Deep Singh**
- Cybersecurity Analyst | SOC & Blue Team
- Portfolio: [Your Portfolio URL]
- GitHub: [@yourusername](https://github.com/yourusername)

---

## 🙏 Acknowledgments

- Built with [Scapy](https://scapy.net/) - The Python packet manipulation library
- Inspired by [Nmap](https://nmap.org/) - The Network Mapper
- Educational resource for cybersecurity students and professionals

---

## ⚖️ Disclaimer

This tool is provided "as is" without warranty of any kind. The authors are not responsible for any misuse or damage caused by this software. Use at your own risk and always comply with applicable laws and regulations.

**Remember: With great power comes great responsibility. Scan ethically!** 🛡️
