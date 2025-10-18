import logging
import subprocess
import os

class RuleGenerator:
    def __init__(self, firewall_type):
        self.logger = logging.getLogger('RuleGenerator')
        self.firewall_type = firewall_type
        self.blocked_ips = set()  # Track manually blocked IPs

    def generate_and_apply_rule(self, ip_address):
        """
        Generates and applies a firewall rule to block a given IP address.
        Manual unblock required.
        """
        if self.firewall_type == 'iptables':
            success = self._apply_iptables_rule(ip_address)
        elif self.firewall_type == 'windows':
            success = self._apply_windows_rule(ip_address)
        else:
            self.logger.error(f"Unsupported firewall type: {self.firewall_type}. Please check settings.py")
            return False
        
        # Add to tracked blocked IPs if successful
        if success:
            self.blocked_ips.add(ip_address)
            self.logger.info(f"✅ IP {ip_address} added to blocked list. Manual unblock required.")
        return success

    def unblock_ip(self, ip_address):
        """
        Manually unblock a previously blocked IP address.
        """
        if self.firewall_type == 'iptables':
            success = self._remove_iptables_rule(ip_address)
        elif self.firewall_type == 'windows':
            success = self._remove_windows_rule(ip_address)
        else:
            self.logger.error(f"Unsupported firewall type: {self.firewall_type}")
            return False
        
        if success:
            self.blocked_ips.discard(ip_address)
            self.logger.info(f"✅ Successfully unblocked IP {ip_address}")
        else:
            self.logger.error(f"❌ Failed to unblock IP {ip_address}")
        
        return success

    def get_blocked_ips(self):
        """Return list of currently blocked IPs"""
        return list(self.blocked_ips)

    def _apply_iptables_rule(self, ip_address):
        """Applies a DROP rule using iptables on Linux systems."""
        try:
            # Check if rule already exists
            if self._iptables_rule_exists(ip_address):
                self.logger.info(f"iptables rule for {ip_address} already exists")
                return True

            block_command = ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
            self.logger.info(f"Applying iptables rule: {' '.join(block_command)}")
            subprocess.run(block_command, check=True)
            self.logger.info(f"Successfully blocked IP {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to apply iptables rule: {e}")
            return False
        except FileNotFoundError:
            self.logger.error("iptables command not found. Ensure it is installed and in your PATH.")
            return False
        except Exception as e:
            self.logger.error(f"An unexpected error occurred: {e}")
            return False

    def _remove_iptables_rule(self, ip_address):
        """Remove iptables rule for specific IP"""
        try:
            remove_command = ['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP']
            subprocess.run(remove_command, check=True)
            self.logger.info(f"Successfully removed iptables rule for {ip_address}")
            return True
        except subprocess.CalledProcessError:
            self.logger.warning(f"iptables rule for IP {ip_address} not found or already removed")
            return True  # Consider it success if rule doesn't exist
        except Exception as e:
            self.logger.error(f"Error removing iptables rule: {e}")
            return False

    def _iptables_rule_exists(self, ip_address):
        """Check if an iptables rule already exists for the IP"""
        try:
            check_command = ['sudo', 'iptables', '-C', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(check_command, capture_output=True)
            return result.returncode == 0
        except:
            return False

    def _apply_windows_rule(self, ip_address):
        """Applies a block rule using Windows Defender Firewall with netsh."""
        try:
            rule_name = f"BLOCK_IP_{ip_address.replace('.', '_')}"
            
            # Check if rule already exists
            if self._windows_rule_exists(rule_name):
                self.logger.info(f"Windows rule {rule_name} already exists")
                return True

            block_command = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule', 
                f'name="{rule_name}"', 'dir=in', 'action=block', 
                f'remoteip={ip_address}'
            ]
            self.logger.info(f"Applying Windows Firewall rule: {' '.join(block_command)}")
            subprocess.run(block_command, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
            self.logger.info(f"Successfully blocked IP {ip_address} using Windows Firewall.")
            return True

        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to apply Windows Firewall rule: {e}")
            return False
        except Exception as e:
            self.logger.error(f"An unexpected error occurred: {e}")
            return False

    def _remove_windows_rule(self, ip_address):
        """Remove Windows Firewall rule for specific IP"""
        try:
            rule_name = f"BLOCK_IP_{ip_address.replace('.', '_')}"
            unblock_command = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule', 
                f'name="{rule_name}"'
            ]
            self.logger.info(f"Removing Windows Firewall rule: {' '.join(unblock_command)}")
            subprocess.run(unblock_command, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
            self.logger.info(f"Successfully removed Windows rule for {ip_address}")
            return True
        except subprocess.CalledProcessError:
            self.logger.warning(f"Windows rule for IP {ip_address} not found or already removed")
            return True  # Consider it success if rule doesn't exist
        except Exception as e:
            self.logger.error(f"Error removing Windows rule: {e}")
            return False

    def _windows_rule_exists(self, rule_name):
        """Check if a Windows Firewall rule already exists"""
        try:
            check_command = ['netsh', 'advfirewall', 'firewall', 'show', 'rule', f'name="{rule_name}"']
            result = subprocess.run(check_command, capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
            return "Rule Name" in result.stdout
        except:
            return False

    def log_incident(self, ip_address, features):
        """Logs a detected anomaly and the action taken."""
        self.logger.warning(f"ANOMALY DETECTED! IP: {ip_address}. Blocking...")
        self.logger.info(f"Associated features: {features}")