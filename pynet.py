import sys
import os
import argparse
import logging
import json
import csv
import signal
import time
import threading
import queue
from datetime import datetime
from collections import defaultdict, Counter
import socket
import struct

# ============================================================================
# CONFIGURATION
# ============================================================================
class Config:
    VERSION = "1.0.1"
    DEFAULT_INTERFACE = "wlan0"
    DEFAULT_PACKET_COUNT = 0
    DEFAULT_TIMEOUT = None
    BUFFER_SIZE = 65535
    QUEUE_SIZE = 1000
    COLORS = {
        'RED': '\033[91m',
        'GREEN': '\033[92m',
        'YELLOW': '\033[93m',
        'BLUE': '\033[94m',
        'MAGENTA': '\033[95m',
        'CYAN': '\033[96m',
        'WHITE': '\033[97m',
        'RESET': '\033[0m',
        'BOLD': '\033[1m'
    }

# ============================================================================
# LOGGING SETUP
# ============================================================================
def setup_logging(verbose: bool = False) -> logging.Logger:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    return logging.getLogger('PyNetAnalyzer')

logger = setup_logging()

# ============================================================================
# PROTOCOL PARSERS
# ============================================================================
class ProtocolParser:
    @staticmethod
    def parse_ethernet(data: bytes):
        if len(data) < 14: return None
        eth_header = struct.unpack('!6s6sH', data[:14])
        dest_mac = ':'.join(f'{b:02x}' for b in eth_header[0])
        src_mac = ':'.join(f'{b:02x}' for b in eth_header[1])
        eth_proto = socket.ntohs(eth_header[2])
        return {
            'dest_mac': dest_mac,
            'src_mac': src_mac,
            'protocol': eth_proto,
            'protocol_name': {0x0800: 'IPv4', 0x0806: 'ARP', 0x86DD: 'IPv6'}.get(eth_proto, f'Unknown(0x{eth_proto:04x})'),
            'payload': data[14:]
        }
    
    @staticmethod
    def parse_ip(data: bytes):
        if len(data) < 20: return None
        ip_header = struct.unpack('!BBHHHBBH4s4s', data[:20])
        version_ihl = ip_header[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0xF) * 4
        tos = ip_header[1]
        total_length = ip_header[2]
        identification = ip_header[3]
        flags_fragment = ip_header[4]
        ttl = ip_header[5]
        protocol = ip_header[6]
        checksum = ip_header[7]
        src_ip = socket.inet_ntoa(ip_header[8])
        dst_ip = socket.inet_ntoa(ip_header[9])
        flags = (flags_fragment >> 13) & 0x7
        fragment_offset = flags_fragment & 0x1FFF
        protocol_names = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 51: 'AH', 89: 'OSPF'}
        return {
            'version': version,
            'header_length': ihl,
            'tos': tos,
            'total_length': total_length,
            'identification': identification,
            'flags': {
                'dont_fragment': bool(flags & 0x2),
                'more_fragments': bool(flags & 0x1)
            },
            'fragment_offset': fragment_offset,
            'ttl': ttl,
            'protocol': protocol,
            'protocol_name': protocol_names.get(protocol, f'Unknown({protocol})'),
            'checksum': checksum,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'payload': data[ihl:]
        }
    
    @staticmethod
    def parse_tcp(data: bytes):
        if len(data) < 20: return None
        tcp_header = struct.unpack('!HHLLBBHHH', data[:20])
        src_port = tcp_header[0]
        dst_port = tcp_header[1]
        sequence = tcp_header[2]
        acknowledgment = tcp_header[3]
        offset_reserved = tcp_header[4]
        tcp_header_length = (offset_reserved >> 4) * 4
        flags = tcp_header[5]
        window = tcp_header[6]
        checksum = tcp_header[7]
        urgent_pointer = tcp_header[8]
        return {
            'src_port': src_port,
            'dst_port': dst_port,
            'sequence': sequence,
            'acknowledgment': acknowledgment,
            'header_length': tcp_header_length,
            'flags': {
                'URG': bool(flags & 0x20),
                'ACK': bool(flags & 0x10),
                'PSH': bool(flags & 0x08),
                'RST': bool(flags & 0x04),
                'SYN': bool(flags & 0x02),
                'FIN': bool(flags & 0x01)
            },
            'flags_raw': flags,
            'window': window,
            'checksum': checksum,
            'urgent_pointer': urgent_pointer,
            'payload': data[tcp_header_length:] if tcp_header_length <= len(data) else b''
        }
    
    @staticmethod
    def parse_udp(data: bytes):
        if len(data) < 8: return None
        udp_header = struct.unpack('!HHHH', data[:8])
        return {
            'src_port': udp_header[0],
            'dst_port': udp_header[1],
            'length': udp_header[2],
            'checksum': udp_header[3],
            'payload': data[8:]
        }
    
    @staticmethod
    def parse_icmp(data: bytes):
        if len(data) < 4: return None
        icmp_header = struct.unpack('!BBH', data[:4])
        icmp_types = {
            0: 'Echo Reply', 3: 'Destination Unreachable', 5: 'Redirect', 8: 'Echo Request',
            11: 'Time Exceeded', 12: 'Parameter Problem'
        }
        return {
            'type': icmp_header[0],
            'type_name': icmp_types.get(icmp_header[0], f'Type {icmp_header[0]}'),
            'code': icmp_header[1],
            'checksum': icmp_header[2],
            'payload': data[4:]
        }
    
    @staticmethod
    def identify_application_protocol(port: int, payload: bytes):
        port_map = {
            20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
            5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP-ALT', 27017: 'MongoDB'
        }
        if port in port_map:
            return port_map[port]
        if payload:
            payload_str = payload[:50]
            if payload_str.startswith(b'HTTP'): return 'HTTP'
            elif payload_str.startswith(b'GET ') or payload_str.startswith(b'POST '): return 'HTTP'
            elif payload_str.startswith(b'\x16\x03'): return 'TLS'
            elif b'SSH-' in payload_str: return 'SSH'
        return 'Unknown'

# ============================================================================
# PACKET CLASS
# ============================================================================
class Packet:
    def __init__(self, raw_data: bytes, timestamp: float = None, has_ethernet: bool = True):
        self.raw_data = raw_data
        self.timestamp = timestamp or time.time()
        self.length = len(raw_data)
        self.has_ethernet = has_ethernet
        self.ethernet = None
        self.ip = None
        self.tcp = None
        self.udp = None
        self.icmp = None
        self.application_protocol = None
        self._parse()
    
    def _parse(self):
        parser = ProtocolParser()
        
        if self.has_ethernet:
            # Linux: parse Ethernet first
            self.ethernet = parser.parse_ethernet(self.raw_data)
            if not self.ethernet:
                return
            if self.ethernet['protocol'] == 0x0800:  # IPv4
                self.ip = parser.parse_ip(self.ethernet['payload'])
        else:
            # Windows: raw IP packet (no Ethernet header)
            self.ip = parser.parse_ip(self.raw_data)
        
        if not self.ip:
            return
        
        # Parse transport layer
        if self.ip['protocol'] == 6:  # TCP
            self.tcp = parser.parse_tcp(self.ip['payload'])
            if self.tcp:
                self.application_protocol = parser.identify_application_protocol(
                    self.tcp['dst_port'], self.tcp['payload']
                )
        elif self.ip['protocol'] == 17:  # UDP
            self.udp = parser.parse_udp(self.ip['payload'])
            if self.udp:
                self.application_protocol = parser.identify_application_protocol(
                    self.udp['dst_port'], self.udp['payload']
                )
        elif self.ip['protocol'] == 1:  # ICMP
            self.icmp = parser.parse_icmp(self.ip['payload'])
    
    def get_summary(self):
        parts = [f"[{datetime.fromtimestamp(self.timestamp).strftime('%H:%M:%S.%f')[:-3]}]"]
        parts.append(f"Len:{self.length}")
        if self.ip:
            parts.append(f"{self.ip['src_ip']} → {self.ip['dst_ip']}")
            parts.append(self.ip['protocol_name'])
            if self.tcp:
                parts.append(f"Port {self.tcp['src_port']} → {self.tcp['dst_port']}")
                flags = ''.join([k for k, v in self.tcp['flags'].items() if v])
                if flags:
                    parts.append(f"[{flags}]")
            elif self.udp:
                parts.append(f"Port {self.udp['src_port']} → {self.udp['dst_port']}")
            elif self.icmp:
                parts.append(self.icmp['type_name'])
            if self.application_protocol:
                parts.append(f"({self.application_protocol})")
        return ' '.join(parts)
    
    def get_detailed(self):
        lines = []
        lines.append(f"\n{'='*70}")
        lines.append(f"Packet captured at {datetime.fromtimestamp(self.timestamp)}")
        lines.append(f"Length: {self.length} bytes")
        lines.append(f"{'='*70}")
        if self.ethernet:
            lines.append("\nEthernet Layer:")
            lines.append(f"  Source MAC: {self.ethernet['src_mac']}")
            lines.append(f"  Dest MAC: {self.ethernet['dest_mac']}")
            lines.append(f"  Protocol: {self.ethernet['protocol_name']}")
        if self.ip:
            lines.append("\nIP Layer:")
            lines.append(f"  Version: {self.ip['version']}")
            lines.append(f"  Source IP: {self.ip['src_ip']}")
            lines.append(f"  Dest IP: {self.ip['dst_ip']}")
            lines.append(f"  Protocol: {self.ip['protocol_name']}")
            lines.append(f"  TTL: {self.ip['ttl']}")
            lines.append(f"  Total Length: {self.ip['total_length']}")
        if self.tcp:
            lines.append("\nTCP Layer:")
            lines.append(f"  Source Port: {self.tcp['src_port']}")
            lines.append(f"  Dest Port: {self.tcp['dst_port']}")
            lines.append(f"  Sequence: {self.tcp['sequence']}")
            lines.append(f"  Acknowledgment: {self.tcp['acknowledgment']}")
            lines.append(f"  Flags: {', '.join([k for k, v in self.tcp['flags'].items() if v])}")
            lines.append(f"  Window: {self.tcp['window']}")
        if self.udp:
            lines.append("\nUDP Layer:")
            lines.append(f"  Source Port: {self.udp['src_port']}")
            lines.append(f"  Dest Port: {self.udp['dst_port']}")
            lines.append(f"  Length: {self.udp['length']}")
        if self.icmp:
            lines.append("\nICMP Layer:")
            lines.append(f"  Type: {self.icmp['type_name']}")
            lines.append(f"  Code: {self.icmp['code']}")
        if self.application_protocol:
            lines.append(f"\nApplication Protocol: {self.application_protocol}")
        return '\n'.join(lines)
    
    def to_dict(self):
        return {
            'timestamp': self.timestamp,
            'length': self.length,
            'ethernet': self.ethernet,
            'ip': self.ip,
            'tcp': self.tcp,
            'udp': self.udp,
            'icmp': self.icmp,
            'application_protocol': self.application_protocol
        }

# ============================================================================
# RAW SOCKET CAPTURE
# ============================================================================
class RawSocketCapture:
    def __init__(self, interface: str = None):
        self.interface = interface
        self.socket = None
        self.running = False
        self.is_windows = False
        self.has_ethernet = True
    
    def start(self):
        try:
            # Try Linux AF_PACKET first
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            if self.interface: 
                s.bind((self.interface, 0))
            self.has_ethernet = True
            self.is_windows = False
            logger.info(f"Created AF_PACKET raw socket on {self.interface}")
            return s
        except (AttributeError, OSError):
            try:
                # Windows AF_INET fallback
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((socket.gethostbyname(socket.gethostname()), 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                self.has_ethernet = False  # Windows raw sockets don't include Ethernet
                self.is_windows = True
                logger.info("Created AF_INET raw socket (Windows mode - no Ethernet headers)")
                return s
            except Exception as e:
                logger.error(f"Failed to create raw socket: {e}")
                logger.error("Try running with root/administrator privileges")
                return None
    
    def stop(self, sock: socket.socket):
        if sock:
            if self.is_windows:
                try: 
                    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except: 
                    pass
            sock.close()

# ============================================================================
# STATISTICS ENGINE
# ============================================================================
class Statistics:
    def __init__(self):
        self.start_time = time.time()
        self.packet_count = 0
        self.total_bytes = 0
        self.protocol_counts = Counter()
        self.application_protocols = Counter()
        self.conversations = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'start_time': None, 'last_time': None
        })
        self.endpoints = defaultdict(lambda: {
            'packets_sent': 0, 'packets_received': 0,
            'bytes_sent': 0, 'bytes_received': 0
        })
        self.tcp_flags = Counter()
        self.tcp_connections = defaultdict(int)
        self.anomalies = []
    
    def update(self, packet: Packet):
        self.packet_count += 1
        self.total_bytes += packet.length
        if packet.ip:
            proto = packet.ip['protocol_name']
            self.protocol_counts[proto] += 1
            src_ip = packet.ip['src_ip']
            dst_ip = packet.ip['dst_ip']
            self.endpoints[src_ip]['packets_sent'] += 1
            self.endpoints[src_ip]['bytes_sent'] += packet.length
            self.endpoints[dst_ip]['packets_received'] += 1
            self.endpoints[dst_ip]['bytes_received'] += packet.length
            if packet.tcp:
                src_port = packet.tcp['src_port']
                dst_port = packet.tcp['dst_port']
                conv_key = tuple(sorted([
                    (src_ip, src_port),
                    (dst_ip, dst_port)
                ]))
                conv = self.conversations[conv_key]
                conv['packets'] += 1
                conv['bytes'] += packet.length
                conv['last_time'] = packet.timestamp
                if conv['start_time'] is None:
                    conv['start_time'] = packet.timestamp
                for flag, value in packet.tcp['flags'].items():
                    if value: 
                        self.tcp_flags[flag] += 1
                if packet.tcp['flags']['SYN'] and not packet.tcp['flags']['ACK']:
                    self.tcp_connections[dst_ip] += 1
            elif packet.udp:
                src_port = packet.udp['src_port']
                dst_port = packet.udp['dst_port']
                conv_key = tuple(sorted([
                    (src_ip, src_port),
                    (dst_ip, dst_port)
                ]))
                conv = self.conversations[conv_key]
                conv['packets'] += 1
                conv['bytes'] += packet.length
                conv['last_time'] = packet.timestamp
                if conv['start_time'] is None:
                    conv['start_time'] = packet.timestamp
        if packet.application_protocol:
            self.application_protocols[packet.application_protocol] += 1
    
    def detect_anomalies(self, packet: Packet):
        if packet.tcp:
            src_ip = packet.ip['src_ip']
            if packet.tcp['flags']['SYN'] and not packet.tcp['flags']['ACK']:
                if self.tcp_connections[src_ip] > 20:
                    self.anomalies.append({
                        'type': 'Possible Port Scan',
                        'source': src_ip,
                        'details': f'{self.tcp_connections[src_ip]} SYN packets',
                        'timestamp': packet.timestamp
                    })
            if packet.tcp['flags']['RST']:
                if self.tcp_flags['RST'] > 100:
                    self.anomalies.append({
                        'type': 'Possible RST Flood',
                        'source': packet.ip['src_ip'],
                        'destination': packet.ip['dst_ip'],
                        'timestamp': packet.timestamp
                    })
    
    def get_summary(self):
        duration = time.time() - self.start_time
        lines = []
        lines.append(f"\n{'='*70}")
        lines.append("PACKET CAPTURE STATISTICS")
        lines.append(f"{'='*70}")
        lines.append(f"Duration: {duration:.2f} seconds")
        lines.append(f"Total Packets: {self.packet_count:,}")
        lines.append(f"Total Bytes: {self.total_bytes:,}")
        lines.append(f"Average Rate: {self.packet_count/duration:.2f} packets/sec")
        lines.append(f"Average Throughput: {self.total_bytes/duration/1024:.2f} KB/sec")
        lines.append(f"\n{'='*70}")
        lines.append("Protocol Distribution:")
        lines.append(f"{'='*70}")
        for proto, count in self.protocol_counts.most_common(10):
            percentage = (count / self.packet_count * 100) if self.packet_count > 0 else 0
            lines.append(f"  {proto:15s}: {count:6d} ({percentage:5.2f}%)")
        if self.application_protocols:
            lines.append(f"\n{'='*70}")
            lines.append("Application Protocols:")
            lines.append(f"{'='*70}")
            for proto, count in self.application_protocols.most_common(10):
                percentage = (count / self.packet_count * 100) if self.packet_count > 0 else 0
                lines.append(f"  {proto:15s}: {count:6d} ({percentage:5.2f}%)")
        lines.append(f"\n{'='*70}")
        lines.append("Top 10 Conversations (by bytes):")
        lines.append(f"{'='*70}")
        sorted_convs = sorted(
            self.conversations.items(),
            key=lambda x: x[1]['bytes'],
            reverse=True
        )[:10]
        for conv_key, stats in sorted_convs:
            ep1, ep2 = conv_key
            lines.append(f"  {ep1[0]}:{ep1[1]} ↔ {ep2[0]}:{ep2[1]}")
            lines.append(f"    Packets: {stats['packets']:,}, Bytes: {stats['bytes']:,}")
        lines.append(f"\n{'='*70}")
        lines.append("Top 10 Endpoints (by total traffic):")
        lines.append(f"{'='*70}")
        sorted_endpoints = sorted(
            self.endpoints.items(),
            key=lambda x: x[1]['bytes_sent'] + x[1]['bytes_received'],
            reverse=True
        )[:10]
        for ip, stats in sorted_endpoints:
            total = stats['bytes_sent'] + stats['bytes_received']
            lines.append(f"  {ip:15s}")
            lines.append(f"    Sent: {stats['bytes_sent']:,} bytes, Received: {stats['bytes_received']:,} bytes")
            lines.append(f"    Total: {total:,} bytes")
        if self.tcp_flags:
            lines.append(f"\n{'='*70}")
            lines.append("TCP Flags Distribution:")
            lines.append(f"{'='*70}")
            for flag, count in self.tcp_flags.most_common():
                lines.append(f"  {flag:5s}: {count:6d}")
        if self.anomalies:
            lines.append(f"\n{'='*70}")
            lines.append("DETECTED ANOMALIES:")
            lines.append(f"{'='*70}")
            for anomaly in self.anomalies[-10:]:
                ts = datetime.fromtimestamp(anomaly['timestamp'])
                lines.append(f"  [{ts}] {anomaly['type']}")
                lines.append(f"    Source: {anomaly.get('source', 'N/A')}")
                if 'destination' in anomaly:
                    lines.append(f"    Destination: {anomaly['destination']}")
                lines.append(f"    Details: {anomaly.get('details', 'N/A')}")
        return '\n'.join(lines)
    
    def export_json(self, filename: str):
        data = {
            'summary': {
                'total_packets': self.packet_count,
                'total_bytes': self.total_bytes,
                'duration': time.time() - self.start_time
            },
            'protocols': dict(self.protocol_counts),
            'application_protocols': dict(self.application_protocols),
            'tcp_flags': dict(self.tcp_flags),
            'top_conversations': [
                {
                    'endpoints': [list(k[0]), list(k[1])],
                    'stats': v
                }
                for k, v in sorted(
                    self.conversations.items(),
                    key=lambda x: x[1]['bytes'],
                    reverse=True
                )[:20]
            ],
            'top_endpoints': [
                {
                    'ip': k,
                    'stats': v
                }
                for k, v in sorted(
                    self.endpoints.items(),
                    key=lambda x: x[1]['bytes_sent'] + x[1]['bytes_received'],
                    reverse=True
                )[:20]
            ],
            'anomalies': self.anomalies
        }
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        logger.info(f"Statistics exported to {filename}")
    
    def export_csv(self, filename: str):
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Protocol', 'Count', 'Percentage'])
            for proto, count in self.protocol_counts.most_common():
                percentage = (count / self.packet_count * 100) if self.packet_count > 0 else 0
                writer.writerow([proto, count, f'{percentage:.2f}%'])
        logger.info(f"CSV exported to {filename}")

# ============================================================================
# DISPLAY FILTER ENGINE
# ============================================================================
class DisplayFilter:
    @staticmethod
    def apply(packet: Packet, filter_expr: str):
        if not filter_expr:
            return True
        try:
            parts = filter_expr.strip().split()
            if len(parts) != 3:
                return True
            field, operator, value = parts
            packet_value = DisplayFilter._get_field_value(packet, field)
            if packet_value is None:
                return False
            value = value.strip('\'"')
            if operator == '==':
                return str(packet_value) == value
            elif operator == '!=':
                return str(packet_value) != value
            elif operator == '>':
                return float(packet_value) > float(value)
            elif operator == '<':
                return float(packet_value) < float(value)
            elif operator == '>=':
                return float(packet_value) >= float(value)
            elif operator == '<=':
                return float(packet_value) <= float(value)
            elif operator == 'contains':
                return value.lower() in str(packet_value).lower()
        except Exception as e:
            logger.debug(f"Filter error: {e}")
            return True
        return True
    
    @staticmethod
    def _get_field_value(packet: Packet, field: str):
        try:
            if field.startswith('ip.'):
                if not packet.ip: return None
                subfield = field[3:]
                if subfield == 'src': return packet.ip['src_ip']
                elif subfield == 'dst': return packet.ip['dst_ip']
                elif subfield == 'proto': return packet.ip['protocol']
                elif subfield == 'ttl': return packet.ip['ttl']
            elif field.startswith('tcp.'):
                if not packet.tcp: return None
                subfield = field[4:]
                if subfield == 'port': return packet.tcp['src_port'] or packet.tcp['dst_port']
                elif subfield == 'srcport': return packet.tcp['src_port']
                elif subfield == 'dstport': return packet.tcp['dst_port']
                elif subfield == 'flags': return packet.tcp['flags_raw']
            elif field.startswith('udp.'):
                if not packet.udp: return None
                subfield = field[4:]
                if subfield == 'port': return packet.udp['src_port'] or packet.udp['dst_port']
                elif subfield == 'srcport': return packet.udp['src_port']
                elif subfield == 'dstport': return packet.udp['dst_port']
            elif field == 'frame.len':
                return packet.length
        except Exception as e:
            logger.debug(f"Field extraction error: {e}")
            return None
        return None

# ============================================================================
# PACKET ANALYZER ENGINE
# ============================================================================
class PacketAnalyzer:
    def __init__(self, interface: str = None, bpf_filter: str = None,
                 display_filter: str = None, output_file: str = None,
                 verbose: bool = False):
        self.interface = interface or Config.DEFAULT_INTERFACE
        self.bpf_filter = bpf_filter
        self.display_filter = display_filter
        self.output_file = output_file
        self.verbose = verbose
        self.statistics = Statistics()
        self.capture_backend = RawSocketCapture(self.interface)
        self.packet_queue = queue.Queue(maxsize=Config.QUEUE_SIZE)
        self.running = False
        self.packets_captured = []
        logger.info(f"Initialized PyNetAnalyzer v{Config.VERSION}")
        logger.info(f"Interface: {self.interface}")
        if self.bpf_filter: logger.info(f"BPF Filter: {self.bpf_filter}")
        if self.display_filter: logger.info(f"Display Filter: {self.display_filter}")
    
    def start_capture(self, packet_count: int = 0, timeout: float = None,
                     display_mode: str = 'summary'):
        self.running = True
        sock = self.capture_backend.start()
        if not sock:
            logger.error("Failed to create capture socket")
            return
        
        has_ethernet = self.capture_backend.has_ethernet
        
        def signal_handler(sig, frame):
            logger.info("\nStopping capture...")
            self.running = False
        
        signal.signal(signal.SIGINT, signal_handler)
        processor_thread = threading.Thread(
            target=self._process_packets,
            args=(display_mode,)
        )
        processor_thread.daemon = True
        processor_thread.start()
        logger.info("Starting packet capture...")
        logger.info("Press Ctrl+C to stop\n")
        start_time = time.time()
        count = 0
        try:
            while self.running:
                if timeout and (time.time() - start_time) > timeout:
                    logger.info("Capture timeout reached")
                    break
                if packet_count > 0 and count >= packet_count:
                    logger.info(f"Captured {count} packets")
                    break
                try:
                    raw_data, addr = sock.recvfrom(Config.BUFFER_SIZE)
                    packet = Packet(raw_data, time.time(), has_ethernet=has_ethernet)
                    if DisplayFilter.apply(packet, self.display_filter):
                        self.packet_queue.put(packet, block=False)
                        count += 1
                except queue.Full:
                    logger.warning("Packet queue full, dropping packet")
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.debug(f"Receive error: {e}")
                    continue
        except KeyboardInterrupt:
            logger.info("\nCapture interrupted by user")
        finally:
            self.running = False
            time.sleep(0.5)
            self.capture_backend.stop(sock)
            print(self.statistics.get_summary())
            if self.output_file:
                self._save_output()
    
    def _process_packets(self, display_mode: str):
        while self.running or not self.packet_queue.empty():
            try:
                packet = self.packet_queue.get(timeout=0.1)
                self.statistics.update(packet)
                self.statistics.detect_anomalies(packet)
                if self.output_file:
                    self.packets_captured.append(packet)
                if display_mode == 'summary':
                    print(packet.get_summary())
                elif display_mode == 'detailed':
                    print(packet.get_detailed())
                elif display_mode == 'verbose':
                    print(packet.get_detailed())
                    if self.verbose and packet.tcp and packet.tcp['payload']:
                        print(f"\nPayload ({len(packet.tcp['payload'])} bytes):")
                        print(packet.tcp['payload'][:100])
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Processing error: {e}")
    
    def _save_output(self):
        ext = os.path.splitext(self.output_file)[1].lower()
        if ext == '.json':
            self._save_json()
        elif ext == '.csv':
            self._save_csv()
        else:
            self._save_text()
    
    def _save_json(self):
        data = {
            'capture_info': {
                'interface': self.interface,
                'filter': self.display_filter,
                'packet_count': len(self.packets_captured)
            },
            'packets': [p.to_dict() for p in self.packets_captured]
        }
        with open(self.output_file, 'w') as f:
            json.dump(data, f, indent=2)
        logger.info(f"Saved {len(self.packets_captured)} packets to {self.output_file}")
    
    def _save_csv(self):
        with open(self.output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'Timestamp', 'Length', 'Src IP', 'Dst IP', 'Protocol',
                'Src Port', 'Dst Port', 'App Protocol'
            ])
            for packet in self.packets_captured:
                row = [
                    datetime.fromtimestamp(packet.timestamp),
                    packet.length,
                    packet.ip['src_ip'] if packet.ip else '',
                    packet.ip['dst_ip'] if packet.ip else '',
                    packet.ip['protocol_name'] if packet.ip else '',
                    packet.tcp['src_port'] if packet.tcp else (packet.udp['src_port'] if packet.udp else ''),
                    packet.tcp['dst_port'] if packet.tcp else (packet.udp['dst_port'] if packet.udp else ''),
                    packet.application_protocol or ''
                ]
                writer.writerow(row)
        logger.info(f"Saved {len(self.packets_captured)} packets to {self.output_file}")
    
    def _save_text(self):
        with open(self.output_file, 'w') as f:
            for i, packet in enumerate(self.packets_captured, 1):
                f.write(f"\n{'='*70}\n")
                f.write(f"Packet #{i}\n")
                f.write(packet.get_detailed())
                f.write('\n')
        logger.info(f"Saved {len(self.packets_captured)} packets to {self.output_file}")

# ============================================================================
# CLI INTERFACE
# ============================================================================
def print_banner():
    banner = f"""
{'='*70}
    PyNetAnalyzer - Advanced Python Packet Analyzer
    Version {Config.VERSION}
    TShark-like functionality in pure Python
{'='*70}
"""
    print(Config.COLORS['CYAN'] + banner + Config.COLORS['RESET'])

def main():
    print_banner()
    parser = argparse.ArgumentParser(
        description='PyNetAnalyzer - Advanced packet analyzer with TShark functionality',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i eth0 -c 100
  %(prog)s -i eth0 -d "tcp.port == 80" -o capture.json
  %(prog)s -i eth0 -d "ip.src == 192.168.1.1" -v
  %(prog)s -i eth0 -c 1000 -o packets.csv
  %(prog)s -i eth0 -t 60 --stats stats.json
        """
    )
    parser.add_argument('-i', '--interface',
                       default=Config.DEFAULT_INTERFACE,
                       help=f'Network interface (default: {Config.DEFAULT_INTERFACE})')
    parser.add_argument('-c', '--count', type=int,
                       default=Config.DEFAULT_PACKET_COUNT,
                       help='Number of packets to capture (0=unlimited)')
    parser.add_argument('-t', '--timeout', type=float,
                       help='Capture timeout in seconds')
    parser.add_argument('-f', '--bpf-filter',
                       help='BPF capture filter (not implemented in raw mode)')
    parser.add_argument('-d', '--display-filter',
                       help='Display filter (e.g., "tcp.port == 80")')
    parser.add_argument('-o', '--output',
                       help='Save packets to file (.json, .csv, or .txt)')
    parser.add_argument('--stats',
                       help='Export statistics to JSON file')
    parser.add_argument('--stats-csv',
                       help='Export statistics to CSV file')
    parser.add_argument('-m', '--mode',
                       choices=['summary', 'detailed', 'verbose'],
                       default='summary',
                       help='Display mode (default: summary)')
    parser.add_argument('-v', '--verbose',
                       action='store_true',
                       help='Verbose output')
    parser.add_argument('--no-color',
                       action='store_true',
                       help='Disable colored output')
    parser.add_argument('--version',
                       action='version',
                       version=f'%(prog)s {Config.VERSION}')
    args = parser.parse_args()
    global logger
    logger = setup_logging(args.verbose)
    if args.no_color:
        for key in Config.COLORS:
            Config.COLORS[key] = ''
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        logger.warning("Not running as root - capture may fail")
        logger.warning("Try: sudo python3 " + " ".join(sys.argv))
    analyzer = PacketAnalyzer(
        interface=args.interface,
        bpf_filter=args.bpf_filter,
        display_filter=args.display_filter,
        output_file=args.output,
        verbose=args.verbose
    )
    try:
        analyzer.start_capture(
            packet_count=args.count,
            timeout=args.timeout,
            display_mode=args.mode
        )
    except Exception as e:
        logger.error(f"Capture failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    if args.stats:
        analyzer.statistics.export_json(args.stats)
    if args.stats_csv:
        analyzer.statistics.export_csv(args.stats_csv)
    logger.info("Capture complete")

if __name__ == "__main__":
    main()
