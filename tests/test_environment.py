# tests/test_environment.py

import sys
import subprocess

def test_environment():
    """Test if the environment is set up correctly"""
    print("🧪 Testing Environment Setup...")
    
    # Test Python version
    python_version = sys.version_info
    print(f"✅ Python version: {python_version.major}.{python_version.minor}.{python_version.micro}")
    
    # Test imports
    try:
        import scapy.all
        print("✅ Scapy imported successfully")
    except ImportError:
        print("❌ Scapy import failed")
    
    try:
        import pandas as pd
        print("✅ Pandas imported successfully")
    except ImportError:
        print("❌ Pandas import failed")
    
    # Test network privileges (requires admin rights for packet capture)
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        print("✅ Network privileges: SUCCESS (Admin rights detected)")
    except PermissionError:
        print("⚠️  Network privileges: Need admin rights for packet capture")
    
    print("🧪 Environment test completed!")

if __name__ == "__main__":
    test_environment()