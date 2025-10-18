#sniffer.py

import time
import logging
from scapy.all import sniff, IP, TCP, UDP, ICMP
import pandas as pd
from datetime import datetime

class PacketSniffer:
    def __init__(self, interface="eth0", max_packets=1000, timeout=30):
        self.interface = interface
        self.max_packets = max_packets
        self.timeout = timeout
        self.packets_data = []
        self.is_sniffing = False
        
        # Configure logging
        self.logger = logging.getLogger('PacketSniffer')
        
    def packet_handler(self, packet):
        """Process each captured packet"""
        try:
            packet_info = self.extract_packet_info(packet)
            if packet_info:
                self.packets_data.append(packet_info)
                self.logger.debug(f"Captured packet: {packet_info['src_ip']} -> {packet_info['dst_ip']}")
                
        except Exception as e:
            self.logger.error(f"Error processing packet: {e}")
    
    def extract_packet_info(self, packet):
        """Extract basic information from a packet"""
        packet_info = {
            'timestamp': datetime.now().isoformat(),
            'packet_size': len(packet)
        }
        
        # IP Layer information
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            packet_info.update({
                'src_ip': ip_layer.src,
                'dst_ip': ip_layer.dst,
                'protocol': ip_layer.proto
            })
        else:
            return None  # Skip non-IP packets for now
        
        # TCP Layer information
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            packet_info.update({
                'src_port': tcp_layer.sport,
                'dst_port': tcp_layer.dport,
                'flags': str(tcp_layer.flags)
            })
        
        # UDP Layer information
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            packet_info.update({
                'src_port': udp_layer.sport,
                'dst_port': udp_layer.dport,
                'flags': 'UDP'
            })
        
        # ICMP Layer information
        elif packet.haslayer(ICMP):
            packet_info.update({
                'src_port': 0,
                'dst_port': 0,
                'flags': 'ICMP'
            })
        
        return packet_info
    
    def start_capture(self, duration=60):
        """Start packet capture for specified duration"""
        self.logger.info(f"Starting packet capture on interface {self.interface} for {duration} seconds")
        self.packets_data = []  # Clear previous data
        self.is_sniffing = True
        
        start_time = time.time()
        
        try:
            # Start sniffing with scapy
            sniff(
                iface=self.interface,
                prn=self.packet_handler,
                count=self.max_packets,
                timeout=min(duration, self.timeout)
            )
            
        except Exception as e:
            self.logger.error(f"Error during packet capture: {e}")
            return False
        
        self.is_sniffing = False
        capture_duration = time.time() - start_time
        
        self.logger.info(f"Packet capture completed. Captured {len(self.packets_data)} packets in {capture_duration:.2f} seconds")
        return True
    
    def save_to_csv(self, filename=None):
        """Save captured packets to CSV file"""
        if not self.packets_data:
            self.logger.warning("No packet data to save")
            return False
        
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"data/packet_capture_{timestamp}.csv"
        
        try:
            df = pd.DataFrame(self.packets_data)
            df.to_csv(filename, index=False)
            self.logger.info(f"Packet data saved to {filename}")
            return True
        except Exception as e:
            self.logger.error(f"Error saving to CSV: {e}")
            return False
    
    def get_statistics(self):
        """Get basic statistics about captured packets"""
        if not self.packets_data:
            return {"total_packets": 0}
        
        df = pd.DataFrame(self.packets_data)
        
        stats = {
            'total_packets': len(df),
            'unique_src_ips': df['src_ip'].nunique(),
            'unique_dst_ips': df['dst_ip'].nunique(),
            'avg_packet_size': df['packet_size'].mean(),
            'protocols': df['protocol'].value_counts().to_dict()
        }
        
        return stats
    
    def display_live_traffic(self, max_display=10):
        """Display live traffic in a simple format"""
        print("\n📡 Live Traffic Capture (Recent Packets):")
        print("-" * 80)
        print(f"{'Time':<12} {'Source IP':<15} {'Dest IP':<15} {'Protocol':<8} {'Size':<6}")
        print("-" * 80)
        
        recent_packets = self.packets_data[-max_display:]
        for packet in recent_packets:
            time_str = packet['timestamp'][11:19]  # Extract HH:MM:SS
            proto = self.get_protocol_name(packet.get('protocol', 0))
            print(f"{time_str:<12} {packet['src_ip']:<15} {packet['dst_ip']:<15} {proto:<8} {packet['packet_size']:<6}")
    
    def get_protocol_name(self, protocol_num):
        """Convert protocol number to name"""
        protocol_map = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}
        return protocol_map.get(protocol_num, str(protocol_num))