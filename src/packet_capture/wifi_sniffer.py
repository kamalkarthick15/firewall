# wifi_sniffer.py

import time
import logging
from scapy.all import sniff, Dot11, IP, TCP, UDP
from .sniffer import PacketSniffer

class WiFiSniffer(PacketSniffer):
    def __init__(self, interface="wlan0", monitor_mode=False, **kwargs):
        super().__init__(interface=interface, **kwargs)
        self.monitor_mode = monitor_mode
        self.wifi_packets = []
        
        if monitor_mode:
            self.logger.info("WiFi monitor mode enabled - will capture all WiFi packets")
        else:
            self.logger.info("WiFi managed mode - capturing only packets to/from this device")
    
    def extract_wifi_info(self, packet):
        """Extract WiFi-specific information from packets"""
        wifi_info = {}
        
        if packet.haslayer(Dot11):
            dot11 = packet[Dot11]
            wifi_info.update({
                'wifi_src': dot11.addr2 if hasattr(dot11, 'addr2') else None,
                'wifi_dst': dot11.addr1 if hasattr(dot11, 'addr1') else None,
                'wifi_bssid': dot11.addr3 if hasattr(dot11, 'addr3') else None,
                'wifi_type': 'Management' if dot11.type == 0 else 
                            'Control' if dot11.type == 1 else 'Data'
            })
        
        return wifi_info
    
    def packet_handler_enhanced(self, packet):
        """Enhanced packet handler for WiFi that includes wireless metadata"""
        try:
            # Get basic packet info
            packet_info = self.extract_packet_info(packet)
            if not packet_info:
                return
            
            # Add WiFi-specific information if available
            wifi_info = self.extract_wifi_info(packet)
            packet_info.update(wifi_info)
            
            self.packets_data.append(packet_info)
            
            # Log WiFi packets separately if in monitor mode
            if self.monitor_mode and packet.haslayer(Dot11):
                self.wifi_packets.append(packet_info)
                self.logger.debug(f"WiFi packet: {packet_info.get('wifi_type', 'Unknown')}")
                
        except Exception as e:
            self.logger.error(f"Error processing WiFi packet: {e}")
    
    def start_capture(self, duration=60):
        """Start WiFi packet capture"""
        self.logger.info(f"Starting WiFi capture on {self.interface} (Monitor: {self.monitor_mode})")
        self.packets_data = []
        self.wifi_packets = []
        self.is_sniffing = True
        
        start_time = time.time()
        
        try:
            # Use the enhanced packet handler for WiFi
            sniff(
                iface=self.interface,
                prn=self.packet_handler_enhanced,
                count=self.max_packets,
                timeout=min(duration, self.timeout)
            )
            
        except Exception as e:
            self.logger.error(f"Error during WiFi capture: {e}")
            return False
        
        self.is_sniffing = False
        capture_duration = time.time() - start_time
        
        self.logger.info(f"WiFi capture completed. Captured {len(self.packets_data)} packets in {capture_duration:.2f} seconds")
        
        if self.monitor_mode:
            self.logger.info(f"WiFi-specific packets: {len(self.wifi_packets)}")
            
        return True
    
    def get_wifi_statistics(self):
        """Get WiFi-specific statistics"""
        stats = self.get_statistics()
        
        if self.monitor_mode and self.wifi_packets:
            wifi_df = pd.DataFrame(self.wifi_packets)
            stats.update({
                'total_wifi_packets': len(self.wifi_packets),
                'wifi_packet_types': wifi_df['wifi_type'].value_counts().to_dict() if 'wifi_type' in wifi_df.columns else {},
                'unique_bssids': wifi_df['wifi_bssid'].nunique() if 'wifi_bssid' in wifi_df.columns else 0
            })
        
        return stats