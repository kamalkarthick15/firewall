# main.py

import os
import sys
import logging
import argparse
import pandas as pd

from config import settings
from src.packet_capture.sniffer import PacketSniffer
from src.packet_capture.wifi_sniffer import WiFiSniffer
from src.packet_capture.network_utils import NetworkUtils
from src.feature_engine.extractor import FeatureExtractor
from src.ml_model.detector import AnomalyDetector
from src.rule_engine.generator import RuleGenerator # New import

def setup_logging():
    """Setup logging configuration"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('logs/firewall.log'),
            logging.StreamHandler()
        ]
    )

def detect_wifi_interface(net_utils):
    """Automatically detect WiFi interface"""
    interfaces = net_utils.get_available_interfaces()
    
    # Common WiFi interface names
    wifi_keywords = ['wlan', 'wifi', 'wireless', 'wi-fi']
    
    for interface in interfaces:
        if any(keyword in interface.lower() for keyword in wifi_keywords):
            print(f"🎯 Auto-detected WiFi interface: {interface}")
            return interface
    
    # If no clear WiFi interface, use the default
    default_if = net_utils.get_default_interface()
    print(f"⚠️  No clear WiFi interface found, using: {default_if}")
    return default_if

def test_wifi_capture(interface, duration=30, monitor_mode=False):
    """Test WiFi packet capture functionality"""
    print(f"\n📶 Testing WiFi Packet Capture on {interface}")
    print(f"   Mode: {'Monitor (all WiFi traffic)' if monitor_mode else 'Managed (only your traffic)'}")
    print(f"   Duration: {duration} seconds")
    
    if monitor_mode:
        sniffer = WiFiSniffer(interface=interface, monitor_mode=True, max_packets=1000, timeout=duration)
    else:
        sniffer = PacketSniffer(interface=interface, max_packets=1000, timeout=duration)
    
    success = sniffer.start_capture(duration=duration)
    
    if success and sniffer.packets_data:
        stats = sniffer.get_statistics()
        print(f"\n📊 Capture Statistics:")
        print(f"   Total packets: {stats['total_packets']}")
        print(f"   Unique source IPs: {stats['unique_src_ips']}")
        print(f"   Unique destination IPs: {stats['unique_dst_ips']}")
        print(f"   Average packet size: {stats['avg_packet_size']:.2f} bytes")
        
        if hasattr(sniffer, 'get_wifi_statistics'):
            wifi_stats = sniffer.get_wifi_statistics()
            if 'total_wifi_packets' in wifi_stats:
                print(f"   WiFi packets: {wifi_stats['total_wifi_packets']}")
        
        sniffer.display_live_traffic(max_display=5)
        sniffer.save_to_csv()
        
        return True
    else:
        print("❌ Packet capture failed or no packets captured")
        return False

def main():
    """Main entry point for the adaptive firewall"""
    print("🚀 Adaptive Cybersecurity Firewall - WiFi Packet Capture")
    
    setup_logging()
    logging.info("Starting WiFi Packet Capture Module")
    
    parser = argparse.ArgumentParser(description='Adaptive Firewall WiFi Packet Capture')
    parser.add_argument('--interface', '-i', help='WiFi interface to use')
    parser.add_argument('--duration', '-d', type=int, default=30, help='Capture duration in seconds')
    parser.add_argument('--monitor-mode', '-m', action='store_true', help='Capture all WiFi traffic (requires monitor mode)')
    parser.add_argument('--list-interfaces', '-l', action='store_true', help='List available interfaces')
    parser.add_argument('--extract-features', '-e', help='Path to a CSV file to extract features from')
    parser.add_argument('--train-model', help='Path to a CSV file for model training')
    parser.add_argument('--predict-data', help='Path to a CSV file for anomaly prediction')
    
    args = parser.parse_args()
    
    if args.extract_features:
        extractor = FeatureExtractor()
        try:
            df = pd.read_csv(args.extract_features)
            packet_data = df.to_dict('records')
            
            feature_df = extractor.extract_features(packet_data)
            
            output_filename = os.path.splitext(args.extract_features)[0] + '_features.csv'
            feature_df.to_csv(output_filename, index=False)
            logging.info(f"Extracted features saved to {output_filename}")
            
            print("\n📊 Extracted Features (First 5 rows):")
            print(feature_df.head())
            
        except FileNotFoundError:
            logging.error(f"File not found: {args.extract_features}")
        return
    
    if args.train_model:
        features_for_model = [
            'packet_count', 'bytes_transferred', 'session_duration', 
            'packets_per_second', 'bytes_per_second', 'unique_src_ports', 
            'unique_dst_ports', 'protocol_diversity', 'flag_SYN_count', 
            'flag_FIN_count', 'flag_ACK_count'
        ]

        detector = AnomalyDetector(settings.MODEL_PATH, settings.SCALER_PATH)
        try:
            df = pd.read_csv(args.train_model)
            if detector.train(df, features_for_model, contamination=0.01):
                detector.save_model()
                logging.info("Model trained and saved. Ready for prediction.")
            
        except FileNotFoundError:
            logging.error(f"File not found: {args.train_model}")
        return

    if args.predict_data:
        features_for_model = [
            'packet_count', 'bytes_transferred', 'session_duration', 
            'packets_per_second', 'bytes_per_second', 'unique_src_ports', 
            'unique_dst_ports', 'protocol_diversity', 'flag_SYN_count', 
            'flag_FIN_count', 'flag_ACK_count'
        ]
        
        detector = AnomalyDetector(settings.MODEL_PATH, settings.SCALER_PATH)
        if not detector.load_model():
            logging.error("Failed to load model. Please train the model first.")
            return
            
        try:
            df = pd.read_csv(args.predict_data)
            predictions = detector.predict(df, features_for_model)
            
            if predictions is not None:
                anomalies = predictions[predictions['prediction'] == -1]
                if not anomalies.empty:
                    print("\n🚨 ANOMALIES DETECTED! 🚨")
                    print("-" * 30)

                    # Initialize the rule generator
                    rule_generator = RuleGenerator(settings.FIREWALL_TYPE)
                    
                    # Loop through each detected anomaly
                    for index, row in anomalies.iterrows():
                        ip_to_block = row['src_ip']
                        
                        # Log the incident and generate a rule
                        rule_generator.log_incident(ip_to_block, row.to_dict())
                        
                        # Apply the firewall rule
                        # NOTE: This will require admin/sudo privileges to work!
                        rule_generator.generate_and_apply_rule(ip_to_block, settings.BLOCK_DURATION)

                    print("\n✅ Anomaly processing completed.")

                else:
                    print("\n✅ No anomalies detected in the provided data.")
            
        except FileNotFoundError:
            logging.error(f"File not found: {args.predict_data}")
        return
        
    net_utils = NetworkUtils()
    
    if args.list_interfaces:
        net_utils.get_available_interfaces()
        return
    
    if args.interface:
        interface = args.interface
    else:
        interface = detect_wifi_interface(net_utils)
    
    if not net_utils.test_interface_access(interface):
        print(f"❌ Cannot access interface {interface}. Try:")
        print("   - Running with sudo (Linux/Mac): sudo python main.py")
        print("   - Running as Administrator (Windows)")
        return
    
    print(f"📡 Using WiFi interface: {interface}")
    print(f"⏱️  Capture duration: {args.duration} seconds")
    
    if args.monitor_mode:
        print("🔓 Monitor mode: Capturing ALL WiFi traffic (may require special setup)")
        print("⚠️  Note: Putting interface in monitor mode may disconnect you from WiFi")
    
    print("Press Ctrl+C to stop capture early\n")
    
    try:
        test_wifi_capture(interface, args.duration, args.monitor_mode)
        print("\n✅ WiFi packet capture completed successfully!")
        
    except KeyboardInterrupt:
        print("\n⏹️  Capture stopped by user")
    except Exception as e:
        logging.error(f"Error during WiFi capture: {e}")
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()