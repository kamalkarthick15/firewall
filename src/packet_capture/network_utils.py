# network_utils.py

import psutil
import socket
import logging

class NetworkUtils:
    def __init__(self):
        self.logger = logging.getLogger('NetworkUtils')
    
    def get_available_interfaces(self):
        """Get list of available network interfaces"""
        interfaces = psutil.net_if_addrs()
        available_ifaces = []
        
        print("\n🔍 Available Network Interfaces:")
        print("-" * 40)
        
        for interface_name, addresses in interfaces.items():
            # Check if interface has IPv4 address and is up
            has_ipv4 = any(addr.family == socket.AF_INET for addr in addresses)
            if has_ipv4 and interface_name != 'lo':  # Exclude loopback
                available_ifaces.append(interface_name)
                print(f"✅ {interface_name}")
        
        return available_ifaces
    
    def get_default_interface(self):
        """Try to determine the default network interface"""
        try:
            # Create a socket to find default route
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))  # Google DNS
                local_ip = s.getsockname()[0]
            
            # Find which interface has this IP
            interfaces = psutil.net_if_addrs()
            for interface_name, addresses in interfaces.items():
                for addr in addresses:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        self.logger.info(f"Default interface detected: {interface_name} ({local_ip})")
                        return interface_name
        
        except Exception as e:
            self.logger.warning(f"Could not detect default interface: {e}")
        
        return "eth0"  # Fallback default
    
    def test_interface_access(self, interface):
        """Test if we have permission to capture on this interface"""
        try:
            import scapy.all as scapy
            # Try a quick sniff test (1 packet, 2 second timeout)
            scapy.sniff(iface=interface, count=1, timeout=2)
            return True
        except PermissionError:
            self.logger.error("Permission denied. Try running with sudo/administrator privileges.")
            return False
        except Exception as e:
            self.logger.warning(f"Interface test failed: {e}")
            return False