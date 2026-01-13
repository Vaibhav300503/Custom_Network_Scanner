# Quick Start Guide

## Installation

```bash
# 1. Navigate to project directory
cd Custom_Network_Scanner

# 2. Install dependencies
pip install -r requirements.txt
```

## Basic Usage

### Important Notes
- ⚠️ **Requires root/sudo privileges** to craft raw packets
- ⚠️ **Unix-based OS only** (Linux/macOS or WSL2 on Windows)
- ⚠️ **Authorized use only** - Only scan networks you own or have permission to test

### Quick Examples

```bash
# Scan a single host on top 1000 ports
sudo python main.py --target 192.168.1.1

# Scan entire subnet on specific ports
sudo python main.py --target 192.168.1.0/24 --ports 22,80,443

# Fast scan with 50 threads
sudo python main.py --target 192.168.1.1 --ports 1-10000 --threads 50

# Slow/stealthy scan with delays
sudo python main.py --target 192.168.1.1 --delay 0.5 --threads 5

# Export results to JSON and CSV
sudo python main.py --target 192.168.1.1 --output scan_results
```

## Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--target, -t` | Target IP or subnet (CIDR) | **Required** |
| `--ports, -p` | Ports to scan | `1-1000` |
| `--timeout` | Response timeout (seconds) | `1.0` |
| `--delay` | Delay between packets (seconds) | `0` |
| `--threads` | Number of concurrent threads | `10` |
| `--output, -o` | Output file prefix | None |
| `--verbose, -v` | Verbose output | `False` |
| `--quiet, -q` | Quiet mode | `False` |

## Port Specification Formats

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

## Troubleshooting

### "Permission denied" Error
**Solution**: Run with sudo
```bash
sudo python main.py --target 192.168.1.1
```

### "Platform not supported" Error
**Solution**: Use Linux, macOS, or WSL2 on Windows

### No Hosts Discovered
- Ensure you're on the same network segment (ARP is layer 2)
- Check firewall rules
- Verify subnet notation (e.g., 192.168.1.0/24)

## For More Information

- See [README.md](README.md) for complete documentation
- See [docs/FEATURES.md](docs/FEATURES.md) for detailed feature breakdown
- See [docs/WORKING.md](docs/WORKING.md) for technical internals
