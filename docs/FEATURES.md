# Features Documentation 🎯

Complete breakdown of all features in the Custom Network Scanner.

---

## Table of Contents
- [Core Scanning Features](#core-scanning-features)
- [Intelligence & Fingerprinting](#intelligence--fingerprinting)
- [Performance & Optimization](#performance--optimization)
- [Stealth & Evasion](#stealth--evasion)
- [Output & Reporting](#output--reporting)
- [CLI & User Experience](#cli--user-experience)
- [Safety & Validation](#safety--validation)

---

## Core Scanning Features

### 1. ARP-based Host Discovery

**Purpose**: Identify live hosts on the local network segment

**How it works**:
- Broadcasts ARP "who-has" requests to all IPs in the target subnet
- Listens for ARP replies from active hosts
- Builds a MAC-to-IP mapping table

**Use cases**:
- Network inventory and asset discovery
- Identifying unauthorized devices
- Mapping network topology

**Example**:
```bash
sudo python main.py --target 192.168.1.0/24 --ports 22
```

**Output**:
```
[+] Discovered 5 live hosts:
    192.168.1.1   (00:11:22:33:44:55)
    192.168.1.10  (AA:BB:CC:DD:EE:FF)
    192.168.1.50  (11:22:33:44:55:66)
    ...
```

**Technical details**:
- Uses Scapy's `srp()` function (send/receive at layer 2)
- Operates at the data link layer (OSI Layer 2)
- Only works on local network segments (same broadcast domain)
- Configurable timeout (default: 2 seconds)

**Limitations**:
- Cannot discover hosts across routers (layer 3 boundary)
- Some hosts may have ARP filtering enabled
- Requires raw socket access (root privileges)

---

### 2. TCP SYN Port Scanning

**Purpose**: Identify open TCP ports on target hosts

**How it works**:
- Crafts raw TCP packets with the SYN flag set
- Sends packets to target ports
- Analyzes responses to determine port state:
  - **SYN+ACK** → Port is open (service listening)
  - **RST+ACK** → Port is closed (no service)
  - **No response** → Port is filtered (firewall blocking)
- Sends RST packets to cleanly close half-open connections

**Use cases**:
- Service discovery and enumeration
- Vulnerability assessment preparation
- Network security auditing
- Compliance verification

**Example**:
```bash
# Scan top 1000 ports
sudo python main.py --target 192.168.1.100 --ports 1-1000

# Scan specific ports
sudo python main.py --target 192.168.1.100 --ports 22,80,443,3306,8080
```

**Port state interpretation**:

| Response | TCP Flags | Port State | Meaning |
|----------|-----------|------------|---------|
| SYN+ACK | 0x12 | **Open** | Service is listening |
| RST+ACK | 0x14 | **Closed** | No service on port |
| (none) | - | **Filtered** | Firewall/IDS blocking |

**Technical details**:
- Uses Scapy's `sr1()` function (send/receive single packet)
- Implements "half-open" scanning (no full TCP handshake)
- Randomizes source ports for stealth
- Configurable timeout per port (default: 1 second)
- Automatically sends RST to close connections

**Advantages over full-connect scans**:
- Faster (no full handshake)
- Stealthier (may avoid some IDS signatures)
- Less resource-intensive on target
- Leaves minimal logs on target systems

---

## Intelligence & Fingerprinting

### 3. Service Identification

**Purpose**: Identify what service is running on each open port

**How it works**:
- Maps port numbers to well-known services using IANA registry
- Maintains database of 100+ common services

**Example mappings**:

| Port | Service | Description |
|------|---------|-------------|
| 21 | FTP | File Transfer Protocol |
| 22 | SSH | Secure Shell |
| 23 | Telnet | Unencrypted remote access |
| 25 | SMTP | Email transmission |
| 53 | DNS | Domain Name System |
| 80 | HTTP | Web server |
| 443 | HTTPS | Secure web server |
| 3306 | MySQL | MySQL database |
| 3389 | RDP | Remote Desktop Protocol |
| 5432 | PostgreSQL | PostgreSQL database |
| 8080 | HTTP-Proxy | Alternative HTTP port |

**Output example**:
```
192.168.1.1:22    → SSH
192.168.1.1:80    → HTTP
192.168.1.1:443   → HTTPS
192.168.1.1:3306  → MySQL
```

**Limitations**:
- Based on port number only (not banner grabbing)
- Services may run on non-standard ports
- Cannot detect service versions

---

### 4. OS Fingerprinting

**Purpose**: Identify the operating system of target hosts

**How it works**:
- Analyzes TTL (Time To Live) values in IP packets
- Examines TCP window sizes
- Uses heuristics to guess OS family

**TTL-based detection**:

| TTL Range | Likely OS | Default TTL |
|-----------|-----------|-------------|
| 60-64 | Linux/Unix | 64 |
| 120-128 | Windows | 128 |
| 250-255 | Cisco/Network Device | 255 |

**Example**:
```bash
sudo python main.py --target 192.168.1.0/24 --ports 22,80
```

**Output**:
```
192.168.1.1   → Linux/Unix (TTL: 64)
192.168.1.10  → Windows (TTL: 128)
192.168.1.254 → Cisco Device (TTL: 255)
```

**Technical details**:
- Extracts TTL from IP layer of response packets
- Accounts for TTL decrements from router hops
- Cross-references with TCP window size when available

**Limitations**:
- Not as accurate as Nmap's advanced fingerprinting
- TTL can be modified by firewalls or proxies
- Only provides OS family, not specific version
- Router hops can affect TTL values

---

### 5. Reverse DNS Lookup

**Purpose**: Resolve IP addresses to hostnames

**How it works**:
- Performs PTR record queries for each discovered IP
- Uses Python's `socket.gethostbyaddr()` function
- Provides context about network devices

**Example**:
```
192.168.1.1   → router.local
192.168.1.10  → workstation-01.corp.local
192.168.1.50  → printer-hp-laserjet.local
```

**Use cases**:
- Identifying device roles (routers, printers, servers)
- Detecting naming conventions
- Finding misconfigurations

**Limitations**:
- Requires properly configured reverse DNS zones
- Many networks don't maintain PTR records
- Lookups can be slow (adds latency to scans)

---

## Performance & Optimization

### 6. Multithreaded Scanning

**Purpose**: Scan multiple ports concurrently for speed

**How it works**:
- Uses Python's `ThreadPoolExecutor` from `concurrent.futures`
- Creates a pool of worker threads
- Distributes port scanning tasks across threads
- Aggregates results when complete

**Configuration**:
```bash
# Default: 10 threads
sudo python main.py --target 192.168.1.1 --ports 1-1000

# Fast: 50 threads
sudo python main.py --target 192.168.1.1 --ports 1-1000 --threads 50

# Slow/stealthy: 3 threads
sudo python main.py --target 192.168.1.1 --ports 1-1000 --threads 3
```

**Performance comparison**:

| Threads | 1000 Ports | 10000 Ports |
|---------|------------|-------------|
| 1 | ~1000s | ~10000s |
| 10 | ~100s | ~1000s |
| 50 | ~20s | ~200s |
| 100 | ~10s | ~100s |

**Technical details**:
- Thread-safe result aggregation
- Graceful handling of thread exceptions
- Automatic cleanup on completion or error

**Considerations**:
- More threads = faster scans but noisier
- Too many threads can overwhelm network or target
- Diminishing returns beyond ~50-100 threads

---

### 7. Rate Limiting & Jitter

**Purpose**: Control scan speed to avoid detection and network flooding

**How it works**:
- Introduces configurable delays between packets
- Adds random jitter (±20%) to avoid patterns
- Prevents accidental DoS conditions

**Configuration**:
```bash
# No delay (maximum speed)
sudo python main.py --target 192.168.1.1 --delay 0

# 100ms delay between packets
sudo python main.py --target 192.168.1.1 --delay 0.1

# 1 second delay (very slow/stealthy)
sudo python main.py --target 192.168.1.1 --delay 1
```

**Jitter example**:
```
Delay set to 0.5s:
- Packet 1: wait 0.45s (jitter: -10%)
- Packet 2: wait 0.52s (jitter: +4%)
- Packet 3: wait 0.48s (jitter: -4%)
- Packet 4: wait 0.55s (jitter: +10%)
```

**Benefits**:
- Avoids triggering rate-based IDS rules
- Prevents network congestion
- Reduces target system load
- Makes scans less predictable

---

## Stealth & Evasion

### 8. Source Port Randomization

**Purpose**: Avoid detection by randomizing source ports

**How it works**:
- Generates random source port for each SYN packet
- Uses ports in the ephemeral range (32768-65535)
- Makes scan traffic less distinctive

**Example**:
```
Scan packet 1: 192.168.1.100:45231 → 192.168.1.1:22
Scan packet 2: 192.168.1.100:51847 → 192.168.1.1:80
Scan packet 3: 192.168.1.100:38492 → 192.168.1.1:443
```

**Benefits**:
- Harder to correlate packets as part of same scan
- Bypasses some basic firewall rules
- Mimics legitimate traffic patterns

---

### 9. Half-Open Scanning

**Purpose**: Minimize footprint on target systems

**How it works**:
- Sends SYN, receives SYN+ACK, sends RST (no ACK)
- Never completes the TCP three-way handshake
- Connection never reaches "ESTABLISHED" state

**Comparison**:

**Full-connect scan**:
```
Client → Server: SYN
Server → Client: SYN+ACK
Client → Server: ACK        ← Connection established
Client → Server: FIN        ← Logged by target
Server → Client: FIN+ACK
```

**Half-open scan (SYN scan)**:
```
Client → Server: SYN
Server → Client: SYN+ACK
Client → Server: RST        ← Connection aborted immediately
                            ← May not be logged
```

**Advantages**:
- Faster (fewer packets)
- Less likely to be logged by application
- Lower resource usage on target
- Stealthier (may avoid some IDS signatures)

---

## Output & Reporting

### 10. Terminal Table Output

**Purpose**: Display results in human-readable format

**Features**:
- Color-coded output (green=open, red=closed, yellow=filtered)
- Formatted tables using `tabulate` library
- Summary statistics

**Example**:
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

---

### 11. JSON Export

**Purpose**: Machine-readable output for automation and integration

**Structure**:
```json
{
  "scan_metadata": {
    "timestamp": "2026-01-13T10:49:02+05:30",
    "target": "192.168.1.0/24",
    "ports_scanned": "1-1000",
    "scan_duration": 45.67,
    "scanner_version": "1.0.0"
  },
  "results": [
    {
      "ip": "192.168.1.1",
      "mac": "00:11:22:33:44:55",
      "hostname": "router.local",
      "os_guess": "Linux/Unix",
      "ttl": 64,
      "open_ports": [
        {
          "port": 22,
          "service": "SSH",
          "state": "open"
        },
        {
          "port": 80,
          "service": "HTTP",
          "state": "open"
        }
      ]
    }
  ]
}
```

**Use cases**:
- Integration with SIEM systems
- Automated vulnerability scanning pipelines
- Historical comparison and trending
- Custom reporting and visualization

---

### 12. CSV Export

**Purpose**: Spreadsheet-compatible output for analysis

**Format**:
```csv
timestamp,ip,mac,hostname,os_guess,port,service,state
2026-01-13T10:49:02,192.168.1.1,00:11:22:33:44:55,router.local,Linux/Unix,22,SSH,open
2026-01-13T10:49:02,192.168.1.1,00:11:22:33:44:55,router.local,Linux/Unix,80,HTTP,open
2026-01-13T10:49:02,192.168.1.1,00:11:22:33:44:55,router.local,Linux/Unix,443,HTTPS,open
```

**Use cases**:
- Import into Excel/Google Sheets
- Database bulk imports
- Quick filtering and sorting
- Sharing with non-technical stakeholders

---

## CLI & User Experience

### 13. Professional CLI Interface

**Features**:
- Built with `argparse` for robust argument parsing
- Comprehensive `--help` documentation
- Input validation with clear error messages
- Progress indicators for long scans

**Help output**:
```bash
$ sudo python main.py --help

usage: main.py [-h] --target TARGET [--ports PORTS] [--timeout TIMEOUT]
               [--delay DELAY] [--threads THREADS] [--output OUTPUT]
               [--verbose] [--quiet]

Custom Network Scanner - Authorized Use Only

required arguments:
  --target TARGET, -t TARGET
                        Target IP address or subnet (CIDR notation)

optional arguments:
  --ports PORTS, -p PORTS
                        Ports to scan (default: 1-1000)
  --timeout TIMEOUT     Response timeout in seconds (default: 1)
  --delay DELAY         Delay between packets in seconds (default: 0)
  --threads THREADS     Number of concurrent threads (default: 10)
  --output OUTPUT, -o OUTPUT
                        Output file prefix (generates .json and .csv)
  --verbose, -v         Enable verbose output
  --quiet, -q           Minimal output (errors only)
```

---

### 14. Verbose & Quiet Modes

**Verbose mode** (`--verbose`):
- Shows detailed packet information
- Displays debug messages
- Logs all actions to console and file

**Quiet mode** (`--quiet`):
- Only shows critical errors
- Minimal console output
- Useful for automated scripts

**Example**:
```bash
# Verbose
sudo python main.py --target 192.168.1.1 --verbose

# Quiet
sudo python main.py --target 192.168.1.1 --quiet --output results
```

---

## Safety & Validation

### 15. Privilege Verification

**Purpose**: Ensure scanner has necessary permissions

**Checks performed**:
1. **Platform check**: Verify Unix-based OS (Linux/macOS)
2. **Root check**: Verify UID = 0 (root privileges)
3. **Scapy check**: Verify Scapy can access raw sockets

**Error messages**:
```
[ERROR] This scanner requires a Unix-based operating system (Linux/macOS).
        Current OS: Windows
        Solution: Use WSL2 or a Linux virtual machine.

[ERROR] This scanner requires root privileges.
        Current UID: 1000
        Solution: Run with sudo: sudo python main.py ...
```

---

### 16. Input Validation

**Purpose**: Prevent errors and misuse

**Validations**:
- **IP addresses**: Must be valid IPv4 format
- **Subnets**: Must use valid CIDR notation (e.g., /24)
- **Ports**: Must be 1-65535
- **Timeout**: Must be positive number
- **Threads**: Must be positive integer

**Example errors**:
```
[ERROR] Invalid IP address: 999.999.999.999
[ERROR] Invalid subnet: 192.168.1.0/33 (CIDR must be 0-32)
[ERROR] Invalid port: 99999 (must be 1-65535)
[ERROR] Invalid timeout: -1 (must be positive)
```

---

### 17. Legal Disclaimer

**Purpose**: Remind users of legal and ethical responsibilities

**Displayed on every run**:
```
╔════════════════════════════════════════════════════════════════╗
║                    ⚠️  LEGAL DISCLAIMER ⚠️                     ║
╠════════════════════════════════════════════════════════════════╣
║  This tool is for AUTHORIZED USE ONLY.                         ║
║  Unauthorized network scanning is ILLEGAL.                     ║
║                                                                ║
║  You must have explicit permission to scan any network         ║
║  that you do not own.                                          ║
║                                                                ║
║  By proceeding, you accept full responsibility for your        ║
║  actions and agree to comply with all applicable laws.         ║
╚════════════════════════════════════════════════════════════════╝

Press Enter to acknowledge and continue, or Ctrl+C to exit...
```

---

### 18. Comprehensive Logging

**Purpose**: Audit trail and debugging

**Log levels**:
- **DEBUG**: Detailed packet information
- **INFO**: Scan progress and results
- **WARNING**: Unusual conditions
- **ERROR**: Failures and exceptions

**Log file**: `scanner.log`

**Example entries**:
```
2026-01-13 10:49:02 INFO     Starting scan of 192.168.1.0/24
2026-01-13 10:49:03 INFO     Discovered 5 live hosts via ARP
2026-01-13 10:49:05 DEBUG    Scanning 192.168.1.1:22 - Response: SYN+ACK
2026-01-13 10:49:05 INFO     192.168.1.1:22 - OPEN (SSH)
2026-01-13 10:49:10 WARNING  192.168.1.50 - No response (timeout)
2026-01-13 10:49:15 INFO     Scan complete - 12 open ports found
```

---

## Summary

The Custom Network Scanner provides a comprehensive set of features for authorized network reconnaissance:

✅ **Discovery**: ARP-based host enumeration  
✅ **Scanning**: TCP SYN port scanning  
✅ **Intelligence**: OS fingerprinting and service identification  
✅ **Performance**: Multithreading and rate limiting  
✅ **Stealth**: Randomization and half-open scanning  
✅ **Reporting**: Terminal, JSON, and CSV outputs  
✅ **Safety**: Privilege checks and input validation  
✅ **UX**: Professional CLI with comprehensive help  

For technical details on how these features are implemented, see [WORKING.md](WORKING.md).
