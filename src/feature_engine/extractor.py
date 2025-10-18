# src/feature_engine/extractor.py

import pandas as pd
import logging
from collections import defaultdict
import math
from datetime import datetime

class FeatureExtractor:
    def __init__(self):
        self.logger = logging.getLogger('FeatureExtractor')
    
    def extract_features(self, packets_data):
        """
        Extracts session-based features from a list of packet information.
        
        Args:
            packets_data (list): A list of dictionaries, where each dictionary
                                 represents a single packet's information.
                                 
        Returns:
            pandas.DataFrame: A DataFrame with extracted features for each
                              unique IP session.
        """
        if not packets_data:
            self.logger.warning("No packet data provided for feature extraction.")
            return pd.DataFrame()

        self.logger.info(f"Extracting features from {len(packets_data)} packets...")
        
        sessions = defaultdict(lambda: {
            'packet_count': 0,
            'bytes_transferred': 0,
            'start_time': None,
            'end_time': None,
            'src_ports': set(),
            'dst_ports': set(),
            'protocols': set(),
            'flags_counts': defaultdict(int)
        })

        for packet_info in packets_data:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            
            # Skip packets without valid IP info
            if not src_ip or not dst_ip or not isinstance(src_ip, str) or not isinstance(dst_ip, str):
                continue

            session_key = tuple(sorted((src_ip, dst_ip)))

            # Initialize session if it's the first packet
            if sessions[session_key]['start_time'] is None:
                sessions[session_key]['start_time'] = datetime.fromisoformat(packet_info['timestamp'])
            
            # Update session info
            sessions[session_key]['end_time'] = datetime.fromisoformat(packet_info['timestamp'])
            sessions[session_key]['packet_count'] += 1
            sessions[session_key]['bytes_transferred'] += packet_info.get('packet_size', 0)
            sessions[session_key]['protocols'].add(packet_info.get('protocol'))
            
            if 'src_port' in packet_info and 'dst_port' in packet_info and not math.isnan(packet_info['src_port']) and not math.isnan(packet_info['dst_port']):
                sessions[session_key]['src_ports'].add(int(packet_info['src_port']))
                sessions[session_key]['dst_ports'].add(int(packet_info['dst_port']))
            
            # This is the key change: check if 'flags' is a string before iterating
            flags_value = packet_info.get('flags')
            if isinstance(flags_value, str):
                for flag in flags_value:
                    sessions[session_key]['flags_counts'][flag] += 1
        
        # Convert raw session data into a list of feature dictionaries
        features_list = []
        for (ip1, ip2), session_data in sessions.items():
            duration = (session_data['end_time'] - session_data['start_time']).total_seconds()
            
            features = {
                'src_ip': ip1,
                'dst_ip': ip2,
                'packet_count': session_data['packet_count'],
                'bytes_transferred': session_data['bytes_transferred'],
                'session_duration': duration,
                'packets_per_second': session_data['packet_count'] / (duration if duration > 0 else 1),
                'bytes_per_second': session_data['bytes_transferred'] / (duration if duration > 0 else 1),
                'unique_src_ports': len(session_data['src_ports']),
                'unique_dst_ports': len(session_data['dst_ports']),
                'protocol_diversity': len(session_data['protocols']),
                'flag_SYN_count': session_data['flags_counts'].get('S', 0),
                'flag_FIN_count': session_data['flags_counts'].get('F', 0),
                'flag_ACK_count': session_data['flags_counts'].get('A', 0),
            }
            features_list.append(features)
        
        df = pd.DataFrame(features_list)
        self.logger.info(f"Feature extraction complete. Extracted features for {len(df)} sessions.")
        
        return df