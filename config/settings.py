# config/settings.py

# Network Settings - Update for WiFi
NETWORK_INTERFACE = "wlan0"  # Change this to your actual WiFi interface name
CAPTURE_DURATION = 60
MAX_PACKETS = 10000

# WiFi-specific settings
MONITOR_MODE = False  # Set to True if you want to capture all WiFi traffic (requires special setup)
CHANNEL_HOPPING = False  # Advanced: scan multiple WiFi channels

# Rest of the settings remain the same...
FEATURE_NAMES = [
    'src_ip', 'dst_ip', 'src_port', 'dst_port', 
    'protocol', 'packet_size', 'timestamp'
]

MODEL_PATH = "models/anomaly_detector.pkl"
SCALER_PATH = "models/scaler.pkl"
TRAINING_DATA_PATH = "data/normal_traffic.csv"

FIREWALL_TYPE = "windows"
BLOCK_DURATION = 3600

DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000