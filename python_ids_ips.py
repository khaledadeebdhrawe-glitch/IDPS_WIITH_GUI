#!/usr/bin/env python3



"""



Python IDS/IPS System







This script implements a basic Intrusion Detection/Prevention System with the following features:



1. Packet capture and analysis using scapy



2. Basic signature-based detection for common attacks



3. Logging system for detected threats



4. Simple rule-based blocking mechanism



5. Command-line interface for monitoring



6. Support for both detection (IDS) and prevention (IPS) modes







Dependencies:



    - scapy: for packet capture and analysis



    - netfilterqueue: for packet interception (IPS mode)







Note: This script requires root privileges to run.







Usage:



    sudo python3 python_ids_ips.py --interface eth0 --mode ids



    sudo python3 python_ids_ips.py --interface eth0 --mode ips



"""







import argparse



import datetime



import ipaddress



import logging



import os



import re



import signal



import sys



import time



from typing import Dict, List, Optional, Tuple, Union



import json



CONFIG_FILE = "conf1.json"



EMAIL_ALERTS_DEFAULTS = {

    "enabled": False,

    "smtp_server": "smtp.example.com",

    "smtp_port": 587,

    "username": "",

    "password": "",

    "from_addr": "ids@example.com",

    "to_addr": "admin@example.com"

}



def load_config(path=CONFIG_FILE):

    if not os.path.exists(path):

        return {}

    with open(path, "r") as f:

        data = json.load(f)

    # If email_alerts missing, supply defaults

    if "email_alerts" not in data:

        data["email_alerts"] = EMAIL_ALERTS_DEFAULTS.copy()

    # For partial configs (missing fields), fill with defaults

    if isinstance(data["email_alerts"], dict):

        for k, v in EMAIL_ALERTS_DEFAULTS.items():

            if k not in data["email_alerts"]:

                data["email_alerts"][k] = v

    return data



def save_config(data, path=CONFIG_FILE):

    with open(path, "w") as f:

        json.dump(data, f, indent=4)



def edit_email_config_interactive(config, logger=None):

    section = config.get("email_alerts", EMAIL_ALERTS_DEFAULTS.copy())

    print("\n--- Email Alert Configuration ---")

    for key in EMAIL_ALERTS_DEFAULTS:

        default = section.get(key, EMAIL_ALERTS_DEFAULTS[key])

        prompt = f"{key.replace('_', ' ').title()} [{default}]: "

        val = input(prompt).strip()

        if not val:

            val = default

        # Type casting for booleans and ints:

        if key == "enabled":

            section[key] = val.lower() in ("1", "true", "yes", "on")

        elif key == "smtp_port":

            try:

                section[key] = int(val)

            except ValueError:

                section[key] = EMAIL_ALERTS_DEFAULTS["smtp_port"]

        else:

            section[key] = val

    config["email_alerts"] = section

    if logger:

        logger.info("Email alert configuration updated.")

    else:

        print("Email alert configuration updated.\n")

    config["email_alerts"] = section

    return config







try:



    from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff, send, get_if_addr



    from scapy.layers.http import HTTPRequest, HTTPResponse



except ImportError:



    print("Error: Scapy package is required. Install it using 'pip install scapy'")



    sys.exit(1)







# Configure logging

import os



log_level = logging.INFO

if os.environ.get('IDS_IPS_DEBUG', '').strip() == '1':

    log_level = logging.DEBUG



logging.basicConfig(

    level=log_level,

    format='%(asctime)s - %(levelname)s - %(message)s',

    handlers=[

        logging.FileHandler('ids_ips.log'),

        logging.StreamHandler()

    ]

)



logger = logging.getLogger('ids_ips')







class Rule:



    """Base class for detection rules"""



    def __init__(self, name: str, description: str, severity: str = "medium"):



        self.name = name



        self.description = description



        self.severity = severity



        



    def match(self, packet) -> bool:



        """Check if packet matches rule criteria"""



        raise NotImplementedError("Subclasses must implement match()")







class SignatureRule(Rule):



    """Rule based on string pattern matching"""



    def __init__(self, name: str, description: str, pattern: str, 



                 protocol: str = "any", severity: str = "medium"):



        super().__init__(name, description, severity)



        self.pattern = re.compile(pattern, re.IGNORECASE)



        self.protocol = protocol.lower()



        



    def match(self, packet) -> bool:



        # Only apply the rule to the specified protocol



        if self.protocol != "any":



            if self.protocol == "tcp" and not packet.haslayer(TCP):



                return False



            elif self.protocol == "udp" and not packet.haslayer(UDP):



                return False



            elif self.protocol == "icmp" and not packet.haslayer(ICMP):



                return False



        



        # Check if payload contains the pattern



        if packet.haslayer(Raw):



            payload = packet[Raw].load



            try:



                # Try to decode as string if it's bytes



                if isinstance(payload, bytes):



                    payload_str = payload.decode('utf-8', errors='ignore')



                else:



                    payload_str = str(payload)



                



                if self.pattern.search(payload_str):



                    return True



            except Exception:



                pass



        return False







class IPRule(Rule):



    """Rule based on IP address matching"""



    def __init__(self, name: str, description: str, ip_addresses: List[str], 



                 severity: str = "high"):



        super().__init__(name, description, severity)



        self.ip_addresses = [ipaddress.ip_network(ip) for ip in ip_addresses]



        



    def match(self, packet) -> bool:



        if not packet.haslayer(IP):



            return False



            



        src_ip = packet[IP].src



        dst_ip = packet[IP].dst



        



        try:



            src_ip_obj = ipaddress.ip_address(src_ip)



            dst_ip_obj = ipaddress.ip_address(dst_ip)



            



            for network in self.ip_addresses:



                if src_ip_obj in network or dst_ip_obj in network:



                    return True



        except ValueError:



            pass



            



        return False







class PortScanRule(Rule):



    """Rule to detect port scanning activities"""



    def __init__(self, name: str, description: str, threshold: int = 5, 



                 timeframe: int = 60, severity: str = "high"):



        super().__init__(name, description, severity)



        self.threshold = threshold



        self.timeframe = timeframe  # in seconds



        self.scan_tracker = {}  # {(src_ip, dst_ip): [(timestamp, port), ...]}



        



    def _clean_old_entries(self):



        """Remove entries older than the timeframe"""



        current_time = time.time()



        for key in list(self.scan_tracker.keys()):



            self.scan_tracker[key] = [



                entry for entry in self.scan_tracker[key] 



                if current_time - entry[0] <= self.timeframe



            ]



            if not self.scan_tracker[key]:



                del self.scan_tracker[key]



        



    def match(self, packet) -> bool:



        if not (packet.haslayer(IP) and packet.haslayer(TCP)):



            return False



            



        src_ip = packet[IP].src



        dst_ip = packet[IP].dst



        dst_port = packet[TCP].dport



        



        # Clean old entries



        self._clean_old_entries()



        



        # Record this connection attempt



        key = (src_ip, dst_ip)



        current_time = time.time()



        



        if key not in self.scan_tracker:



            self.scan_tracker[key] = []



        



        # Check if this port was already tried recently



        for _, port in self.scan_tracker[key]:



            if port == dst_port:



                return False  # Not a scan if targeting same port repeatedly



        



        # Add this attempt



        self.scan_tracker[key].append((current_time, dst_port))



        



        # Check if threshold is exceeded



        if len(self.scan_tracker[key]) >= self.threshold:



            # If detected, clear the entries for this pair to avoid continuous alerts



            unique_ports = len(set(port for _, port in self.scan_tracker[key]))



            if unique_ports >= self.threshold:



                self.scan_tracker[key] = []



                



                return True



                



        return False







class DoSRule(Rule):



    """Rule to detect potential DoS attacks"""



    def __init__(self, name: str, description: str, threshold: int = 100, 



                 timeframe: int = 60, severity: str = "critical"):



        super().__init__(name, description, severity)



        self.threshold = threshold



        self.timeframe = timeframe  # in seconds



        self.packet_counter = {}  # {dst_ip: [(timestamp, src_ip), ...]}



        



    def _clean_old_entries(self):



        """Remove entries older than the timeframe"""



        current_time = time.time()



        for key in list(self.packet_counter.keys()):



            self.packet_counter[key] = [



                entry for entry in self.packet_counter[key] 



                if current_time - entry[0] <= self.timeframe



            ]



            if not self.packet_counter[key]:



                del self.packet_counter[key]



        



    def match(self, packet) -> bool:



        if not packet.haslayer(IP):



            return False



            



        src_ip = packet[IP].src



        dst_ip = packet[IP].dst



        



        # Clean old entries



        self._clean_old_entries()



        



        # Record this packet, including port if TCP



        current_time = time.time()



        dst_port = packet[TCP].dport if packet.haslayer(TCP) else None



        if dst_ip not in self.packet_counter:



            self.packet_counter[dst_ip] = []



        self.packet_counter[dst_ip].append((current_time, src_ip, dst_port))



        



        # Check if threshold is exceeded



        if len(self.packet_counter[dst_ip]) >= self.threshold:



            unique_sources = len(set(src for _, src, _ in self.packet_counter[dst_ip]))



            unique_ports = len(set(port for _, _, port in self.packet_counter[dst_ip] if port is not None))



            # Only trigger DoS if focused on a small number of ports (not a port scan)



            if unique_sources < 5 and unique_ports < 5:



                self.packet_counter[dst_ip] = []



                return True



                



        return False







class DetectionEngine:



    """Engine for analyzing packets and detecting threats"""



    def __init__(self):



        self.rules = []



        self.blocked_ips = set()



        self.initialize_rules()



        



    def initialize_rules(self):



        """Initialize the default rule set"""



        # SQL Injection rules



        self.rules.append(SignatureRule(



            "SQL Injection Attempt", 



            "Detected possible SQL injection attack",



            r"('|\").*(\s(OR|AND)\s|SELECT\s|UNION\s|INSERT\s|UPDATE\s|DELETE\s|DROP\s|EXEC\s|--|;)",



            "tcp",



            "high"



        ))



        



        # XSS rules



        self.rules.append(SignatureRule(



            "XSS Attempt",



            "Detected possible cross-site scripting attack",



            r"<script>|javascript:|onerror=|onload=|eval\(|setTimeout\(|document\.cookie",



            "tcp",



            "high"



        ))



        



        # Command injection rules



        self.rules.append(SignatureRule(



            "Command Injection Attempt",



            "Detected possible command injection attack",



            r";\s*(cat|ls|pwd|whoami|echo|bash|sh|curl|wget|nc|netcat)\s|/etc/passwd|/etc/shadow",



            "tcp",



            "critical"



        ))



        



        # Default credentials check



        self.rules.append(SignatureRule(



            "Default Credential Attempt",



            "Detected attempt to use default credentials",



            r"username=root&password=root|username=admin&password=admin|username=admin&password=password",



            "tcp",



            "high"



        ))



        



        # Suspicious IP addresses (example)



        self.rules.append(IPRule(



            "Known Malicious IP",



            "Connection with known malicious IP address",



            ["192.168.100.0/24", "10.0.0.99/32"],  # Example IPs - replace with actual threat IPs



            "high"



        ))



        



        # Port scan detection



        self.rules.append(PortScanRule(



            "Port Scan Detected",



            "Multiple ports scanned from same source",



            threshold=3,  # Lowered for easier testing



            timeframe=60,



            severity="high"



        ))



        



        # DoS detection



        self.rules.append(DoSRule(



            "Potential DoS Attack",



            "High volume of traffic to destination",



            threshold=200,



            timeframe=60,



            severity="critical"



        ))



        



    def add_rule(self, rule: Rule):



        """Add a custom rule to the engine"""



        self.rules.append(rule)



        logger.info(f"Added new rule: {rule.name}")



        



    def analyze_packet(self, packet) -> List[Rule]:



        """



        Analyze a packet against all rules



        Returns a list of matched rules



        """



        matched_rules = []



        



        # Skip if the packet doesn't have an IP layer



        if not packet.haslayer(IP):



            return matched_rules



            



        src_ip = packet[IP].src



        



        



        # Check packet against all rules



        for rule in self.rules:



            try:



                if rule.match(packet):



                    



                    matched_rules.append(rule)



            except Exception as e:



                logger.error(f"Error applying rule {rule.name}: {str(e)}")



                print(f"[ERROR] Rule application error: {rule.name}: {str(e)}")



                



        # Print summary if rules matched



        if matched_rules:



            severities = [rule.severity for rule in matched_rules]



            



            



        return matched_rules



        



    def block_ip(self, ip_address: str):



        """Add an IP to the blocked list and firewall if not already present"""



        import firewall_utils



        



        # Log the blocking attempt



        logger.debug(f"[BLOCK_IP] Attempting to block IP: {ip_address}")



        



        # Check if IP is local or invalid before blocking



        if ip_address.startswith("127.") or ip_address == "0.0.0.0" or ip_address.startswith("255."):



            logger.warning(f"Refusing to block local/special IP: {ip_address}")



            logger.debug(f"[BLOCK_IP] Refused to block local/special IP: {ip_address}")



            return False



            



        # Check if already blocked



        if ip_address in self.blocked_ips:



            logger.info(f"IP {ip_address} is already blocked.")



            logger.debug(f"[BLOCK_IP] IP {ip_address} is already in blocked list, skipping")



            return False



            



        # Attempt to block at firewall



        



        logger.debug(f"[BLOCK_IP] Calling firewall_utils.block_ip for {ip_address}")



        success, msg = firewall_utils.block_ip(ip_address)



        



        if success:



            self.blocked_ips.add(ip_address)



            logger.info(f"Blocked IP {ip_address} at firewall: {msg}")



            



        else:



            logger.warning(f"Failed to block IP {ip_address}: {msg}")



            



            



        return success







    def unblock_ip(self, ip_address: str):



        """Remove an IP from the blocked list and from the firewall"""



        import firewall_utils



        



        if ip_address in self.blocked_ips:



            # First try to unblock at the firewall level



            logger.debug(f"[UNBLOCK_IP] Attempting to unblock IP: {ip_address} at firewall")



            



            



            success, msg = firewall_utils.unblock_ip(ip_address)



            



            if success:



                # Remove from our internal list only if firewall unblock succeeded



                self.blocked_ips.remove(ip_address)



                logger.info(f"Unblocked IP {ip_address} at firewall: {msg}")



                



                return True



            else:



                # Log failure but don't change internal list



                logger.warning(f"Failed to unblock IP {ip_address}: {msg}")



                



                return False



        else:



            logger.debug(f"[UNBLOCK_IP] IP {ip_address} not in blocked list, nothing to do")



            return False







class IDSSystem:



    """Main IDS/IPS system class"""



    def __init__(self, interface: str, mode: str = "ids"):



        self.interface = interface



        self.mode = mode.lower()



        self.detection_engine = DetectionEngine()



        self.running = False



        self.stats = {



            "packets_processed": 0,



            "alerts_triggered": 0,



            "packets_blocked": 0,

            

            "protocols": {

                "TCP": 0,

                "UDP": 0,

                "ICMP": 0,

                "Other": 0

            }



        }



        self.start_time = time.time()



        



        # Verify mode is valid



        if self.mode not in ["ids", "ips"]:



            raise ValueError("Mode must be either 'ids' or 'ips'")



            



        logger.info(f"Initializing {self.mode.upper()} mode on interface {self.interface}")



        logger.debug(f"[MODE_INIT] System initialized with mode={self.mode}, interface={self.interface}")



        



        # Log detailed initialization information



        if self.mode == "ids":



            logger.debug("[MODE_INIT] IDS mode - Will detect threats but NOT block")



            



        elif self.mode == "ips":



            logger.debug("[MODE_INIT] IPS mode - Will detect AND block high/critical severity threats")



            



            



    def _process_packet(self, packet):



        """Process a packet in both IDS and IPS modes"""



        # Skip if packet doesn't have IP layer



        if not packet.haslayer(IP):



            return



            



        self.stats["packets_processed"] += 1



        src_ip = packet[IP].src



        dst_ip = packet[IP].dst



        



        # Log mode and packet details for each packet



        logger.debug(f"[MODE_CHECK] Processing packet in {self.mode.upper()} mode from {src_ip} to {dst_ip}")



        if self.mode == "ids":

            pass

        elif self.mode == "ips":

            pass



        # Log detailed packet information



        if packet.haslayer(TCP):



            proto = "TCP"

            self.stats["protocols"]["TCP"] += 1



            sport = packet[TCP].sport



            dport = packet[TCP].dport



            flags = packet[TCP].flags



            logger.debug(f"[PACKET_DETAILS] {proto} {src_ip}:{sport} -> {dst_ip}:{dport} Flags={flags}")



        elif packet.haslayer(UDP):



            proto = "UDP"

            self.stats["protocols"]["UDP"] += 1



            sport = packet[UDP].sport



            dport = packet[UDP].dport



            logger.debug(f"[PACKET_DETAILS] {proto} {src_ip}:{sport} -> {dst_ip}:{dport}")



        elif packet.haslayer(ICMP):



            proto = "ICMP"

            self.stats["protocols"]["ICMP"] += 1



            icmp_type = packet[ICMP].type



            logger.debug(f"[PACKET_DETAILS] {proto} {src_ip} -> {dst_ip} Type={icmp_type}")



        else:



            proto = "IP"

            self.stats["protocols"]["Other"] += 1



            logger.debug(f"[PACKET_DETAILS] {proto} {src_ip} -> {dst_ip}")



        



        # Analyze the packet against all rules



        matched_rules = self.detection_engine.analyze_packet(packet)



        



        if matched_rules:



            self.stats["alerts_triggered"] += len(matched_rules)



            rule_names = ', '.join([rule.name for rule in matched_rules])



            severity = max([rule.severity for rule in matched_rules], 



                          key=lambda x: ["low", "medium", "high", "critical"].index(x) 



                          if x in ["low", "medium", "high", "critical"] else 0)



            



            # Log alert in both modes



            if self.mode == "ids":



                



                logger.info(f"[IDS] Alert: {rule_names} from {src_ip} (severity: {severity})")



                # Explicit mode check logging for IDS



                logger.debug(f"[MODE_CHECK] IDS mode detected - ALERT ONLY for {src_ip}, severity={severity}")



                



                # IDS mode: NO BLOCKING, just detect and alert



                # This is a key fix - IDS should never block



            elif self.mode == "ips":  # IPS mode



                



                logger.info(f"[IPS] Alert: {rule_names} from {src_ip} (severity: {severity})")



                



                # Log mode check before potential blocking in IPS mode



                logger.debug(f"[MODE_CHECK] IPS mode detected - checking severity for possible blocking of {src_ip}")



                



                



                # Only block in IPS mode and only for high/critical severity rules



                if severity in ["high", "critical"]:



                    # Log before blocking attempt



                    logger.debug(f"[BLOCK_DECISION] IPS mode with {severity} severity - WILL attempt to block {src_ip}")



                    



                    



                    



                    # Log full packet details when blocking is considered



                    packet_details = f"Protocol: {packet.name}"



                    if packet.haslayer(TCP):



                        packet_details += f", TCP ports {packet[TCP].sport}->{packet[TCP].dport}, flags={packet[TCP].flags}"



                    elif packet.haslayer(UDP):



                        packet_details += f", UDP ports {packet[UDP].sport}->{packet[UDP].dport}"



                    elif packet.haslayer(ICMP):



                        packet_details += f", ICMP type={packet[ICMP].type}"



                    logger.debug(f"[BLOCK_PACKET] {src_ip}->{dst_ip} {packet_details}")



                    



                    



                    if self.detection_engine.block_ip(src_ip):



                        self.stats["packets_blocked"] += 1



                        logger.info(f"[IPS] Blocked IP {src_ip} due to {severity} severity threat.")



                        logger.debug(f"[BLOCK_RESULT] Successfully blocked {src_ip}")



                        



                    else:



                        logger.info(f"[IPS] Failed to block IP {src_ip} or already blocked.")



                        logger.debug(f"[BLOCK_RESULT] Failed to block {src_ip} or already blocked")



                        



                else:



                    logger.debug(f"[BLOCK_DECISION] IPS mode with {severity} severity - will NOT block {src_ip} (low severity)")



                    



                    



            



            # Print detailed debugging information about the alert



            



            for rule in matched_rules:



                



                logger.debug(f"[RULE_MATCH] {rule.name} ({rule.severity}) - {rule.description}")











    def start(self):



        """Start the IDS/IPS system"""



        self.running = True



        logger.info(f"Starting IDS/IPS system on interface {self.interface} in {self.mode.upper()} mode.")



        



        



        if self.mode == "ids":

            pass

        elif self.mode == "ips":

            pass



        # Both IDS and IPS modes now use the same packet processing method with scapy



        try:



            sniff(iface=self.interface, prn=self._process_packet, promisc=False ,store=0, stop_filter=lambda x: not self.running )



        except KeyboardInterrupt:



            self.stop()



        except Exception as e:



            logger.error(f"Error in packet sniffing: {str(e)}")



            print(f"[ERROR] Packet sniffing failed: {str(e)}")



            self.stop()



            



        logger.info("IDS/IPS system stopped.")







    def stop(self):



        """Stop the IDS/IPS system"""



        self.running = False



        logger.info("IDS/IPS system stopped.")







    def _signal_handler(self, sig, frame):



        logger.info("Received interrupt signal. Shutting down...")



        self.stop()



        sys.exit(0)







    def display_status(self):



        uptime = time.time() - self.start_time



        logger.info(f"Status: {self.stats}, Uptime: {uptime:.2f}s")







    def interactive_shell(self):

        """

        Start an interactive shell for managing the IDS/IPS system.

        

        This provides a command-line interface for system management:

        - Viewing system status

        - Managing blocked IPs

        - Viewing/adding rules

        - Switching between IDS and IPS modes

        - Setting email alert configuration

        """

        logger.info("Starting interactive shell...")

        

        # Print welcome message and available commands

        print("\n" + "="*60)

        print(f"IDS/IPS Interactive Shell - Running in {self.mode.upper()} mode")

        print("="*60)

        print("Type 'help' for a list of available commands.")

        print("="*60 + "\n")

        

        while self.running:

            try:

                # Display prompt with current mode

                command = input(f"[{self.mode.upper()}]> ").strip()

                

                if not command:

                    continue

                    

                # Log the command

                logger.debug(f"[SHELL] Command entered: {command}")

                

                # Parse the command

                parts = command.split()

                cmd = parts[0].lower()

                args = parts[1:] if len(parts) > 1 else []

                

                # Execute the command

                if cmd in ["exit", "quit", "q"]:

                    print("Exiting interactive shell. System will continue running.")

                    logger.info("Interactive shell exited.")

                    break

                elif cmd == "help":

                    self._show_help()

                elif cmd == "status":

                    self._show_status()

                elif cmd == "list-rules":

                    self._list_rules()

                elif cmd == "list-blocked":

                    self._list_blocked_ips()

                elif cmd == "block":

                    if not args:

                        print("Error: IP address required. Usage: block <ip_address>")

                    else:

                        ip = args[0]

                        try:

                            # Validate IP address format

                            ipaddress.ip_address(ip)

                            success, msg = self.detection_engine.block_ip(ip)

                            if success:

                                print(f"Successfully blocked IP: {ip}")

                                logger.info(f"[SHELL] Manually blocked IP: {ip}")

                            else:

                                print(f"Failed to block IP: {msg}")

                                logger.warning(f"[SHELL] Failed to block IP {ip}: {msg}")

                        except ValueError:

                            print(f"Error: Invalid IP address format: {ip}")

                            logger.error(f"[SHELL] Invalid IP address format: {ip}")

                elif cmd == "unblock":

                    if not args:

                        print("Error: IP address required. Usage: unblock <ip_address>")

                    else:

                        ip = args[0]

                        try:

                            ipaddress.ip_address(ip)

                            if ip in self.detection_engine.blocked_ips:

                                success = self.detection_engine.unblock_ip(ip)

                                if success:

                                    print(f"Successfully unblocked IP: {ip}")

                                    logger.info(f"[SHELL] Manually unblocked IP: {ip}")

                                else:

                                    print(f"Failed to unblock IP: {ip}")

                                    logger.warning(f"[SHELL] Failed to unblock IP: {ip}")

                            else:

                                print(f"IP {ip} is not in the blocked list.")

                        except ValueError:

                            print(f"Error: Invalid IP address format: {ip}")

                            logger.error(f"[SHELL] Invalid IP address format: {ip}")

                elif cmd == "mode":

                    if not args:

                        print(f"Current mode: {self.mode.upper()}")

                    elif args[0].lower() in ["ids", "ips"]:

                        old_mode = self.mode

                        self.mode = args[0].lower()

                        print(f"Mode changed from {old_mode.upper()} to {self.mode.upper()}")

                        logger.info(f"[SHELL] Mode changed from {old_mode.upper()} to {self.mode.upper()}")

                    else:

                        print("Error: Invalid mode. Use 'ids' or 'ips'.")

                elif cmd == "set-email-config":

                    # Reload config, edit, and save changes

                    cfg = load_config()

                    edit_email_config_interactive(cfg, logger)

                    save_config(cfg)

                    print("Email alert configuration updated and saved.")

                    self.email_alerts = cfg["email_alerts"]

                else:

                    print(f"Unknown command: {cmd}. Type 'help' for available commands.")

                    

            except KeyboardInterrupt:

                print("\nUse 'exit' or 'quit' to exit the shell.")

            except Exception as e:

                print(f"Error processing command: {str(e)}")

                logger.error(f"[SHELL] Error processing command: {str(e)}")

    

    def _show_help(self):

        """Display help information for the interactive shell."""

        print("\nAvailable commands:")

        print("  status              - Show current system status")

        print("  list-rules          - Show current detection rules")

        print("  list-blocked        - Show blocked IP addresses")

        print("  block <ip>          - Block an IP address")

        print("  unblock <ip>        - Unblock an IP address")

        print("  mode [ids|ips]      - Show or change current mode")

        print("  set-email-config    - Interactively update email alert configuration")

        print("  help                - Show this help message")

        print("  exit, quit, q       - Exit the interactive shell")

        print("")

    

    def _show_status(self):

        """Display the current status of the IDS/IPS system."""

        uptime = time.time() - self.start_time

        hours, remainder = divmod(uptime, 3600)

        minutes, seconds = divmod(remainder, 60)

        

        print("\nSystem Status:")

        print(f"  Mode: {self.mode.upper()}")

        print(f"  Interface: {self.interface}")

        print(f"  Uptime: {int(hours):02d}:{int(minutes):02d}:{int(seconds):02d}")

        print(f"  Packets processed: {self.stats['packets_processed']}")

        print(f"  Alerts triggered: {self.stats['alerts_triggered']}")

        print(f"  Packets blocked: {self.stats['packets_blocked']}")

        print("\nProtocol distribution:")

        for proto, count in self.stats['protocols'].items():

            print(f"  {proto}: {count}")

        print(f"\nTotal blocked IPs: {len(self.detection_engine.blocked_ips)}")

        print("")

        

    def _list_rules(self):

        """Display the current detection rules."""

        print("\nCurrent Detection Rules:")

        for i, rule in enumerate(self.detection_engine.rules, 1):

            print(f"  {i}. {rule.name} (Severity: {rule.severity})")

            print(f"     Description: {rule.description}")

            if hasattr(rule, 'protocol') and rule.protocol:

                print(f"     Protocol: {rule.protocol}")

            print("")

            

    def _list_blocked_ips(self):

        """Display the currently blocked IP addresses."""

        blocked = self.detection_engine.blocked_ips

        

        print("\nBlocked IP Addresses:")

        if not blocked:

            print("  No IPs currently blocked.")

        else:

            for i, ip in enumerate(sorted(blocked), 1):

                print(f"  {i}. {ip}")

        print("")





# Main function to parse arguments and start the system







def main():

    config = load_config()

    parser = argparse.ArgumentParser(description="Python IDS/IPS System")

    parser.add_argument("--interface", required=False, help="Network interface to monitor (e.g., eth0)")

    parser.add_argument("--mode", choices=["ids", "ips"], default="ids", help="Mode: ids or ips")

    parser.add_argument("--set-email-config", action="store_true", help="Interactively set email alert configuration")

    args = parser.parse_args()



    # Handle config override from CLI

    if args.set_email_config:

        config = edit_email_config_interactive(config, logger)

        save_config(config)

        print("Email alert configuration saved. Exiting.")

        return



    # Use config for interface/mode if args not provided

    interface = args.interface or config.get("interface", "eth0")

    mode = args.mode or config.get("mode", "ids")



    logger.debug(f"[STARTUP] Starting with arguments: interface={interface}, mode={mode}")

    if log_level == logging.INFO:

        logger.info("DEBUG logging is suppressed for performance. To enable full debug logs, set environment variable IDS_IPS_DEBUG=1 before launching the program.")



    # Make email config available globally if needed

    email_alerts = config.get("email_alerts", EMAIL_ALERTS_DEFAULTS.copy())



    ids = IDSSystem(interface, mode)

    ids.email_alerts = email_alerts  # Attach for use in alerts, if needed

    # Register signal handler for graceful shutdown (only in main thread)

    if hasattr(signal, 'signal'):

        signal.signal(signal.SIGINT, ids._signal_handler)

    ids.start()





if __name__ == "__main__":

    main()

