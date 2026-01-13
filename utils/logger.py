"""
Logging Configuration Module

Provides centralized logging with file and console output.
"""

import logging
import sys
from datetime import datetime
from colorama import Fore, Style, init

# Initialize colorama for cross-platform colored output
init(autoreset=True)


class ColoredFormatter(logging.Formatter):
    """
    Custom formatter that adds colors to console output based on log level.
    """
    
    # Color mapping for different log levels
    COLORS = {
        'DEBUG': Fore.CYAN,
        'INFO': Fore.GREEN,
        'WARNING': Fore.YELLOW,
        'ERROR': Fore.RED,
        'CRITICAL': Fore.RED + Style.BRIGHT,
    }
    
    def format(self, record):
        """
        Format log record with appropriate color.
        
        Args:
            record: LogRecord instance
            
        Returns:
            str: Formatted and colored log message
        """
        # Get color for this log level
        color = self.COLORS.get(record.levelname, '')
        
        # Format the message
        record.levelname = f"{color}{record.levelname}{Style.RESET_ALL}"
        
        return super().format(record)


def setup_logger(name: str = 'network_scanner', 
                 log_file: str = 'scanner.log',
                 verbose: bool = False,
                 quiet: bool = False) -> logging.Logger:
    """
    Set up and configure the logger with file and console handlers.
    
    Args:
        name: Logger name
        log_file: Path to log file
        verbose: Enable verbose (DEBUG) output
        quiet: Enable quiet mode (only ERROR and CRITICAL)
        
    Returns:
        logging.Logger: Configured logger instance
    """
    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)  # Capture all levels
    
    # Remove existing handlers to avoid duplicates
    logger.handlers.clear()
    
    # File handler - always logs everything at DEBUG level
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)
    
    # Console handler - level depends on verbose/quiet flags
    console_handler = logging.StreamHandler(sys.stdout)
    
    if quiet:
        console_handler.setLevel(logging.ERROR)
    elif verbose:
        console_handler.setLevel(logging.DEBUG)
    else:
        console_handler.setLevel(logging.INFO)
    
    console_formatter = ColoredFormatter(
        '%(levelname)s: %(message)s'
    )
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    return logger


def log_scan_start(logger: logging.Logger, target: str, ports: str, **kwargs):
    """
    Log the start of a scan with configuration details.
    
    Args:
        logger: Logger instance
        target: Target IP or subnet
        ports: Port specification
        **kwargs: Additional scan parameters
    """
    logger.info("="*70)
    logger.info("SCAN STARTED")
    logger.info("="*70)
    logger.info(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    logger.info(f"Target: {target}")
    logger.info(f"Ports: {ports}")
    
    for key, value in kwargs.items():
        logger.info(f"{key.capitalize()}: {value}")
    
    logger.info("="*70)


def log_scan_complete(logger: logging.Logger, duration: float, 
                     hosts_found: int, ports_scanned: int, open_ports: int):
    """
    Log scan completion with summary statistics.
    
    Args:
        logger: Logger instance
        duration: Scan duration in seconds
        hosts_found: Number of hosts discovered
        ports_scanned: Total number of ports scanned
        open_ports: Number of open ports found
    """
    logger.info("="*70)
    logger.info("SCAN COMPLETED")
    logger.info("="*70)
    logger.info(f"Duration: {duration:.2f} seconds")
    logger.info(f"Hosts discovered: {hosts_found}")
    logger.info(f"Total ports scanned: {ports_scanned}")
    logger.info(f"Open ports found: {open_ports}")
    logger.info("="*70)


if __name__ == "__main__":
    # Test the logger
    print("Testing logger configuration...\n")
    
    # Test normal mode
    print("Normal mode:")
    logger = setup_logger(verbose=False, quiet=False)
    logger.debug("This is a debug message (should not appear)")
    logger.info("This is an info message")
    logger.warning("This is a warning message")
    logger.error("This is an error message")
    
    print("\nVerbose mode:")
    logger_verbose = setup_logger(name='verbose_test', verbose=True, quiet=False)
    logger_verbose.debug("This is a debug message (should appear)")
    logger_verbose.info("This is an info message")
    
    print("\nQuiet mode:")
    logger_quiet = setup_logger(name='quiet_test', verbose=False, quiet=True)
    logger_quiet.info("This is an info message (should not appear)")
    logger_quiet.error("This is an error message (should appear)")
    
    print("\n✅ Logger tests completed!")
