# How It Works - Technical Documentation 🔧

Deep dive into the technical implementation of the Custom Network Scanner.

---

## Table of Contents
- [Architecture Overview](#architecture-overview)
- [Network Protocols](#network-protocols)
- [Packet Crafting with Scapy](#packet-crafting-with-scapy)
- [Scanning Workflow](#scanning-workflow)
- [Concurrency Model](#concurrency-model)
- [Data Flow](#data-flow)
- [Security Considerations](#security-considerations)

---

## Architecture Overview

### Component Diagram

```mermaid
graph TD
    A[main.py - CLI Entry Point] --> B[Privilege Check]
    A --> C[Input Validation]
    B --> D{Root Access?}
    D -->|No| E[Exit with Error]
    D -->|Yes| F[ARP Scanner]
    C --> F
    F --> G[Host Discovery]
    G --> H[SYN Scanner]
    H --> I[Port Scanning]
    I --> J[Fingerprinting]
    J --> K[Service Identification]
    K --> L[Output Formatter]
    L --> M[Terminal Display]
    L --> N[JSON Export]
    L --> O[CSV Export]
```

### Module Responsibilities

| Module | Responsibility | Key Functions |
|--------|---------------|---------------|
| `main.py` | CLI orchestration | Argument parsing, workflow control |
| `privilege_check.py` | Environment validation | Root check, platform check |
| `validation.py` | Input sanitization | IP/port/subnet validation |
| `logger.py` | Logging infrastructure | File and console logging |
| `arp_scanner.py` | Host discovery | ARP request/reply handling |
| `syn_scanner.py` | Port scanning | TCP SYN packet crafting |
| `fingerprinting.py` | Intelligence gathering | OS detection, service mapping |
| `packet_utils.py` | Packet helpers | Crafting, parsing, analysis |

---

## Network Protocols

### ARP (Address Resolution Protocol)

**Purpose**: Map IP addresses to MAC addresses on local networks

**Protocol Details**:
- **Layer**: OSI Layer 2 (Data Link)
- **Packet Type**: Broadcast (Ethernet destination: FF:FF:FF:FF:FF:FF)
- **Operation Codes**:
  - `1` = ARP Request ("Who has IP X.X.X.X?")
  - `2` = ARP Reply ("I have IP X.X.X.X, my MAC is YY:YY:YY:YY:YY:YY")

**ARP Request Packet Structure**:
```
Ethernet Header:
  Destination MAC: FF:FF:FF:FF:FF:FF (broadcast)
  Source MAC: <scanner's MAC>
  EtherType: 0x0806 (ARP)

ARP Payload:
  Hardware Type: 1 (Ethernet)
  Protocol Type: 0x0800 (IPv4)
  Hardware Size: 6 (MAC address length)
  Protocol Size: 4 (IPv4 address length)
  Opcode: 1 (request)
  Sender MAC: <scanner's MAC>
  Sender IP: <scanner's IP>
  Target MAC: 00:00:00:00:00:00 (unknown)
  Target IP: <target IP>
```

**ARP Reply Packet Structure**:
```
Ethernet Header:
  Destination MAC: <scanner's MAC>
  Source MAC: <target's MAC>
  EtherType: 0x0806 (ARP)

ARP Payload:
  Opcode: 2 (reply)
  Sender MAC: <target's MAC>
  Sender IP: <target IP>
  Target MAC: <scanner's MAC>
  Target IP: <scanner's IP>
```

**Why ARP for Host Discovery?**
- Fast (operates at layer 2, no routing delays)
- Reliable (hosts must respond to function on network)
- Comprehensive (discovers all active hosts on segment)
- Difficult to block (required for network operation)

---

### TCP (Transmission Control Protocol)

**Purpose**: Reliable, connection-oriented communication

**Protocol Details**:
- **Layer**: OSI Layer 4 (Transport)
- **Connection**: Three-way handshake (SYN, SYN+ACK, ACK)
- **Flags**: Control bits in TCP header

**TCP Flags**:
```
Bit Position | Flag | Meaning
-------------|------|------------------
0            | FIN  | Finish (close connection)
1            | SYN  | Synchronize (initiate connection)
2            | RST  | Reset (abort connection)
3            | PSH  | Push (send data immediately)
4            | ACK  | Acknowledgment
5            | URG  | Urgent
```

**TCP Three-Way Handshake (Normal Connection)**:
```
Client                          Server
  |                               |
  |  SYN (seq=100)               |
  |----------------------------->|
  |                               |
  |  SYN+ACK (seq=200, ack=101)  |
  |<-----------------------------|
  |                               |
  |  ACK (seq=101, ack=201)      |
  |----------------------------->|
  |                               |
  |  [Connection Established]    |
```

**TCP SYN Scan (Half-Open)**:
```
Scanner                         Target
  |                               |
  |  SYN (seq=random)            |
  |----------------------------->|
  |                               |
  |  SYN+ACK (port open)         |
  |<-----------------------------|  OR
  |  RST+ACK (port closed)       |
  |<-----------------------------|  OR
  |  (no response - filtered)    |
  |                               |
  |  RST (abort connection)      |
  |----------------------------->|
  |                               |
  |  [No connection established] |
```

**TCP Packet Structure (Simplified)**:
```
IP Header:
  Source IP: <scanner IP>
  Destination IP: <target IP>
  Protocol: 6 (TCP)
  TTL: 64 (default)

TCP Header:
  Source Port: <random ephemeral port>
  Destination Port: <target port>
  Sequence Number: <random>
  Acknowledgment Number: 0
  Flags: 0x02 (SYN)
  Window Size: 1024
  Checksum: <calculated>
```

---

## Packet Crafting with Scapy

### Scapy Basics

**Scapy** is a Python library for packet manipulation. It allows:
- Crafting custom packets at any layer
- Sending and receiving packets
- Parsing and analyzing responses

### ARP Request Example

**Python Code**:
```python
from scapy.all import Ether, ARP, srp

# Craft ARP request
arp_request = ARP(pdst="192.168.1.1")  # Target IP
broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast MAC
packet = broadcast / arp_request  # Stack layers

# Send and receive
answered, unanswered = srp(packet, timeout=2, verbose=False)

# Parse response
for sent, received in answered:
    print(f"IP: {received.psrc}, MAC: {received.hwsrc}")
```

**Packet Breakdown**:
```python
>>> packet.show()
###[ Ethernet ]###
  dst       = ff:ff:ff:ff:ff:ff
  src       = 00:11:22:33:44:55
  type      = ARP
###[ ARP ]###
     hwtype    = 0x1
     ptype     = IPv4
     hwlen     = 6
     plen      = 4
     op        = who-has
     hwsrc     = 00:11:22:33:44:55
     psrc      = 192.168.1.100
     hwdst     = 00:00:00:00:00:00
     pdst      = 192.168.1.1
```

---

### TCP SYN Packet Example

**Python Code**:
```python
from scapy.all import IP, TCP, sr1
import random

# Craft SYN packet
ip = IP(dst="192.168.1.1")
tcp = TCP(
    sport=random.randint(1024, 65535),  # Random source port
    dport=80,                            # Target port
    flags="S",                           # SYN flag
    seq=random.randint(0, 2**32 - 1)    # Random sequence number
)
packet = ip / tcp

# Send and receive single response
response = sr1(packet, timeout=1, verbose=False)

# Analyze response
if response:
    if response.haslayer(TCP):
        if response[TCP].flags == 0x12:  # SYN+ACK
            print("Port is OPEN")
            # Send RST to close
            rst = IP(dst="192.168.1.1") / TCP(
                sport=packet[TCP].sport,
                dport=80,
                flags="R",
                seq=response[TCP].ack
            )
            send(rst, verbose=False)
        elif response[TCP].flags == 0x14:  # RST+ACK
            print("Port is CLOSED")
else:
    print("Port is FILTERED (no response)")
```

**Packet Breakdown**:
```python
>>> packet.show()
###[ IP ]###
  version   = 4
  ihl       = 5
  tos       = 0x0
  len       = 40
  id        = 1
  flags     = 
  frag      = 0
  ttl       = 64
  proto     = tcp
  chksum    = 0x7ce7
  src       = 192.168.1.100
  dst       = 192.168.1.1
###[ TCP ]###
     sport     = 45231
     dport     = 80
     seq       = 1234567890
     ack       = 0
     dataofs   = 5
     reserved  = 0
     flags     = S
     window    = 8192
     chksum    = 0x9a3f
     urgptr    = 0
```

---

## Scanning Workflow

### Complete Scan Flow

```mermaid
flowchart TD
    A[Start] --> B[Display Legal Disclaimer]
    B --> C[Parse CLI Arguments]
    C --> D[Validate Inputs]
    D --> E{Valid?}
    E -->|No| F[Show Error & Exit]
    E -->|Yes| G[Check Privileges]
    G --> H{Root?}
    H -->|No| I[Show Error & Exit]
    H -->|Yes| J{Target is Subnet?}
    J -->|Yes| K[ARP Scan Subnet]
    J -->|No| L[Single Host]
    K --> M[List of Live Hosts]
    L --> M
    M --> N[For Each Host]
    N --> O[SYN Scan Ports]
    O --> P[Collect Responses]
    P --> Q[Identify Services]
    Q --> R[Fingerprint OS]
    R --> S[Reverse DNS Lookup]
    S --> T[Aggregate Results]
    T --> U{More Hosts?}
    U -->|Yes| N
    U -->|No| V[Format Output]
    V --> W[Display Table]
    V --> X{Export Requested?}
    X -->|Yes| Y[Write JSON]
    X -->|Yes| Z[Write CSV]
    X -->|No| AA[End]
    Y --> AA
    Z --> AA
```

### Detailed Steps

#### 1. Initialization
```python
# main.py
def main():
    # Display disclaimer
    show_legal_disclaimer()
    
    # Parse arguments
    args = parse_arguments()
    
    # Validate inputs
    validate_target(args.target)
    validate_ports(args.ports)
    
    # Check privileges
    verify_environment()
```

#### 2. Host Discovery (if subnet)
```python
# scanner/arp_scanner.py
class ARPScanner:
    def scan(self, subnet, timeout=2):
        # Craft ARP requests for all IPs in subnet
        arp = ARP(pdst=subnet)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        
        # Send and collect responses
        result = srp(packet, timeout=timeout, verbose=False)[0]
        
        # Parse responses
        hosts = []
        for sent, received in result:
            hosts.append({
                'ip': received.psrc,
                'mac': received.hwsrc
            })
        
        return hosts
```

#### 3. Port Scanning
```python
# scanner/syn_scanner.py
class SYNScanner:
    def scan(self, target_ip, ports, timeout=1, delay=0):
        results = {}
        
        # Use thread pool for concurrency
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit scan tasks
            futures = {
                executor.submit(self._scan_port, target_ip, port, timeout): port
                for port in ports
            }
            
            # Collect results
            for future in as_completed(futures):
                port = futures[future]
                state = future.result()
                results[port] = state
                
                # Rate limiting
                if delay > 0:
                    jitter = random.uniform(-0.2, 0.2)
                    time.sleep(delay * (1 + jitter))
        
        return results
    
    def _scan_port(self, ip, port, timeout):
        # Craft SYN packet
        src_port = random.randint(1024, 65535)
        packet = IP(dst=ip) / TCP(sport=src_port, dport=port, flags="S")
        
        # Send and wait for response
        response = sr1(packet, timeout=timeout, verbose=False)
        
        # Analyze response
        if response is None:
            return "filtered"
        elif response.haslayer(TCP):
            if response[TCP].flags == 0x12:  # SYN+ACK
                # Send RST to close
                rst = IP(dst=ip) / TCP(sport=src_port, dport=port, flags="R", seq=response.ack)
                send(rst, verbose=False)
                return "open"
            elif response[TCP].flags == 0x14:  # RST+ACK
                return "closed"
        
        return "unknown"
```

#### 4. Fingerprinting
```python
# scanner/fingerprinting.py
def guess_os_from_ttl(ttl):
    if 60 <= ttl <= 64:
        return "Linux/Unix"
    elif 120 <= ttl <= 128:
        return "Windows"
    elif 250 <= ttl <= 255:
        return "Cisco/Network Device"
    else:
        return "Unknown"

def identify_service(port):
    services = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        443: "HTTPS",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        # ... 100+ more
    }
    return services.get(port, "Unknown")

def reverse_dns_lookup(ip):
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except socket.herror:
        return None
```

#### 5. Output Generation
```python
# main.py
def display_results(results):
    # Terminal table
    table_data = []
    for host in results:
        for port_info in host['open_ports']:
            table_data.append([
                host['ip'],
                port_info['port'],
                port_info['state'],
                port_info['service'],
                host['os_guess']
            ])
    
    print(tabulate(table_data, headers=['IP', 'Port', 'State', 'Service', 'OS'], tablefmt='grid'))

def export_json(results, filename):
    data = {
        'scan_metadata': {
            'timestamp': datetime.now().isoformat(),
            'target': args.target,
            'ports_scanned': args.ports
        },
        'results': results
    }
    with open(f"{filename}.json", 'w') as f:
        json.dump(data, f, indent=2)

def export_csv(results, filename):
    with open(f"{filename}.csv", 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'ip', 'mac', 'hostname', 'os_guess', 'port', 'service', 'state'])
        for host in results:
            for port_info in host['open_ports']:
                writer.writerow([
                    datetime.now().isoformat(),
                    host['ip'],
                    host['mac'],
                    host['hostname'],
                    host['os_guess'],
                    port_info['port'],
                    port_info['service'],
                    port_info['state']
                ])
```

---

## Concurrency Model

### Threading Architecture

**Why Threads?**
- I/O-bound operation (waiting for network responses)
- Python's GIL (Global Interpreter Lock) is less problematic for I/O
- Simpler than multiprocessing for this use case

**Thread Pool Pattern**:
```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def scan_ports_concurrent(ip, ports, threads=10):
    results = {}
    
    with ThreadPoolExecutor(max_workers=threads) as executor:
        # Submit all tasks
        future_to_port = {
            executor.submit(scan_single_port, ip, port): port
            for port in ports
        }
        
        # Collect results as they complete
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                state = future.result()
                results[port] = state
            except Exception as e:
                logger.error(f"Error scanning port {port}: {e}")
                results[port] = "error"
    
    return results
```

**Thread Safety**:
- Each thread scans independent ports (no shared state)
- Results dictionary is only written to, not read during scanning
- Scapy handles its own internal locking

**Performance Tuning**:
```python
# Conservative (stealthy)
threads = 5
delay = 0.5

# Balanced
threads = 10
delay = 0.1

# Aggressive (fast but noisy)
threads = 50
delay = 0
```

---

## Data Flow

### Data Structures

**Host Discovery Result**:
```python
{
    'ip': '192.168.1.1',
    'mac': '00:11:22:33:44:55'
}
```

**Port Scan Result**:
```python
{
    80: 'open',
    443: 'open',
    22: 'open',
    23: 'closed',
    8080: 'filtered'
}
```

**Complete Host Information**:
```python
{
    'ip': '192.168.1.1',
    'mac': '00:11:22:33:44:55',
    'hostname': 'router.local',
    'os_guess': 'Linux/Unix',
    'ttl': 64,
    'open_ports': [
        {'port': 22, 'service': 'SSH', 'state': 'open'},
        {'port': 80, 'service': 'HTTP', 'state': 'open'},
        {'port': 443, 'service': 'HTTPS', 'state': 'open'}
    ]
}
```

**Final Scan Results**:
```python
{
    'scan_metadata': {
        'timestamp': '2026-01-13T10:49:02+05:30',
        'target': '192.168.1.0/24',
        'ports_scanned': '1-1000',
        'scan_duration': 45.67,
        'hosts_discovered': 5,
        'total_ports_scanned': 5000,
        'open_ports_found': 23
    },
    'results': [
        { /* host 1 */ },
        { /* host 2 */ },
        { /* host 3 */ }
    ]
}
```

---

## Security Considerations

### Stealth Techniques

**1. Source Port Randomization**
```python
src_port = random.randint(1024, 65535)
```
- Avoids pattern detection
- Mimics legitimate traffic

**2. Scan Jitter**
```python
jitter = random.uniform(-0.2, 0.2)  # ±20%
actual_delay = configured_delay * (1 + jitter)
```
- Breaks timing patterns
- Harder to detect with rate-based IDS

**3. Half-Open Scanning**
- Never completes TCP handshake
- May not be logged by application layer
- Leaves minimal footprint

### Detection Risks

**How This Scanner Can Be Detected**:
1. **IDS Signatures**: SYN scans have known patterns
2. **Rate-Based Detection**: Many SYNs to different ports
3. **Firewall Logs**: Connection attempts logged
4. **Network Monitoring**: Unusual ARP traffic

**Mitigation Strategies**:
- Use `--delay` to slow scans
- Reduce `--threads` to minimize burst traffic
- Scan during maintenance windows
- Coordinate with network administrators

### Ethical Considerations

**Always**:
- ✅ Get written authorization
- ✅ Document scope and timing
- ✅ Respect rate limits
- ✅ Report findings responsibly

**Never**:
- ❌ Scan networks without permission
- ❌ Exploit discovered vulnerabilities
- ❌ Disrupt network operations
- ❌ Access unauthorized systems

---

## Performance Characteristics

### Benchmarks (Approximate)

**ARP Scan** (192.168.1.0/24):
- Time: ~2-3 seconds
- Packets sent: 256 (one per IP)
- Packets received: ~5-20 (typical home/office network)

**Port Scan** (1000 ports, single host):
- 1 thread: ~1000 seconds (16+ minutes)
- 10 threads: ~100 seconds (~2 minutes)
- 50 threads: ~20 seconds
- 100 threads: ~10 seconds

**Memory Usage**:
- Base: ~30MB (Python + Scapy)
- Per thread: ~1-2MB
- Total (50 threads): ~60-100MB

**Network Bandwidth**:
- SYN packet: ~60 bytes
- 1000 ports: ~60KB
- 10,000 ports: ~600KB
- Negligible for modern networks

---

## Limitations & Future Work

### Current Limitations

1. **IPv4 Only**: No IPv6 support
2. **TCP Only**: No UDP scanning
3. **Basic Fingerprinting**: TTL-based only
4. **No Service Versioning**: Can't detect Apache 2.4 vs 2.2
5. **Local Network**: ARP requires layer 2 access

### Potential Enhancements

1. **IPv6 Support**: Use ICMPv6 for discovery
2. **UDP Scanning**: Send UDP probes, detect ICMP unreachable
3. **Service Versioning**: Banner grabbing and pattern matching
4. **Advanced Fingerprinting**: TCP/IP stack analysis (like Nmap)
5. **Evasion Techniques**: Fragmentation, decoys, spoofing
6. **Vulnerability Scanning**: Integrate with CVE databases
7. **Web UI**: Real-time scan visualization
8. **Distributed Scanning**: Coordinate multiple scanners

---

## Conclusion

The Custom Network Scanner demonstrates:
- **Low-level networking** with raw packet manipulation
- **Protocol understanding** of ARP and TCP
- **Concurrent programming** for performance
- **Security awareness** with stealth techniques
- **Professional software design** with modular architecture

This project serves as an excellent educational tool for understanding network reconnaissance and security testing fundamentals.

For feature details, see [FEATURES.md](FEATURES.md).
