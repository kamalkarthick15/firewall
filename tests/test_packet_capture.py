# test_packet_capture.py

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from src.packet_capture.sniffer import PacketSniffer
from src.packet_capture.network_utils import NetworkUtils
import time

def test_sniffer_class():
    """Test the PacketSniffer class functionality"""
    print("🧪 Testing PacketSniffer Class...")
    
    # Test initialization
    sniffer = PacketSniffer(interface="lo", max_packets=10, timeout=5)
    print("✅ PacketSniffer initialized successfully")
    
    # Test packet info extraction (simulated packet)
    from scapy.all import IP, TCP
    test_packet = IP(src="192.168.1.1", dst="192.168.1.2")/TCP(sport=1234, dport=80)
    packet_info = sniffer.extract_packet_info(test_packet)
    
    expected_keys = ['timestamp', 'packet_size', 'src_ip', 'dst_ip', 'protocol', 'src_port', 'dst_port']
    if all(key in packet_info for key in expected_keys):
        print("✅ Packet info extraction works correctly")
    else:
        print("❌ Packet info extraction failed")
        return False
    
    return True

def test_network_utils():
    """Test NetworkUtils class"""
    print("\n🧪 Testing NetworkUtils Class...")
    
    net_utils = NetworkUtils()
    
    # Test interface listing
    interfaces = net_utils.get_available_interfaces()
    if interfaces:
        print("✅ Network interface detection works")
    else:
        print("⚠️  No network interfaces found")
    
    # Test default interface detection
    default_if = net_utils.get_default_interface()
    print(f"✅ Default interface: {default_if}")
    
    return True

if __name__ == "__main__":
    print("🚀 Starting Packet Capture Tests...\n")
    
    test_sniffer_class()
    test_network_utils()
    
    print("\n🧪 All basic tests completed!")
    print("\n📝 Next: Run 'python main.py --list-interfaces' to see available interfaces")
    print("📝 Then: Run 'sudo python main.py --duration 30' to test actual packet capture")