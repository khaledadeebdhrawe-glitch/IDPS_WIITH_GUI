#!/usr/bin/env python3







"""







GUI Interface for Python IDS/IPS System















This script provides a graphical user interface for the Python IDS/IPS system with the following features:







1. Main monitoring window showing real-time packet analysis







2. Status display showing system statistics







3. Control panel for starting/stopping the system







4. Interface selection dropdown







5. Mode selection (IDS/IPS)







6. Table view of detected threats







7. IP management panel for viewing/managing blocked IPs







8. Log viewer







9. Real-time statistics graphs







10. System configuration panel















Dependencies:







    - tkinter: for GUI components







    - matplotlib: for real-time graphs







    - python_ids_ips.py: the core IDS/IPS system















Usage:







    python3 gui_ids_ips.py







"""















import os







import sys







import time







import threading







import queue







import logging



# Add the current directory to Python path

current_dir = os.path.dirname(os.path.abspath(__file__))

if current_dir not in sys.path:

    sys.path.append(current_dir)



# Import firewall utilities

from firewall_utils import block_ip, unblock_ip



import subprocess







import re







import tkinter as tk







from tkinter import ttk, scrolledtext, messagebox, filedialog







from datetime import datetime







import json







import socket

import ipaddress















# Try to import matplotlib for graphs







try:







    import matplotlib.pyplot as plt







    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg







    from matplotlib.figure import Figure







    import matplotlib.animation as animation







    import numpy as np







    MATPLOTLIB_AVAILABLE = True







except ImportError:







    MATPLOTLIB_AVAILABLE = False







    print("Warning: matplotlib not available. Real-time graphs will be disabled.")







    print("To install: pip install matplotlib")















# Import the IDS/IPS system







try:







    from python_ids_ips import IDSSystem, Rule, SignatureRule, IPRule, PortScanRule, DoSRule, DetectionEngine







    IDS_IPS_IMPORTED = True







except ImportError:







    IDS_IPS_IMPORTED = False







    print("Error: python_ids_ips.py not found or contains errors.")



    print("Make sure python_ids_ips.py is in the same directory as gui_ids_ips.py")







# --- NetfilterQueue Dependency Check ---



try:



    import netfilterqueue



    NETFILTER_AVAILABLE = True



except ImportError:



    NETFILTER_AVAILABLE = False



    print("[WARNING] NetfilterQueue is not installed. IPS mode will NOT work. Run:\n  sudo apt-get install libnetfilter-queue-dev\n  pip install NetfilterQueue\n")















# Configure logging with aggressive flushing and error handling

print("Setting up logging system with immediate writing...")



# Create a basic logger

logger = logging.getLogger('gui_ids_ips')

logger.setLevel(logging.DEBUG)



# Clean up any existing handlers

for handler in logger.handlers[:]:

    if hasattr(handler, 'close'):

        try:

            handler.close()

        except Exception as e:

            print(f"Warning: Error closing handler: {e}")

    logger.removeHandler(handler)



# Standard log format with timestamp

formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')



# Add a console handler for immediate feedback

console_handler = logging.StreamHandler(sys.stdout)

console_handler.setLevel(logging.INFO)

console_handler.setFormatter(formatter)

logger.addHandler(console_handler)



# Make sure the root logger doesn't capture our logs

logger.propagate = False



# Get absolute path for log file

log_dir = os.path.dirname(os.path.abspath(__file__))

log_file = os.path.join(log_dir, 'gui_ids_ips.log')

print(f"Log file path: {log_file}")



try:

    # Ensure the directory exists

    if not os.path.exists(log_dir):

        os.makedirs(log_dir, exist_ok=True)

        print(f"Created log directory: {log_dir}")

    

    # Test directory write permissions

    if not os.access(log_dir, os.W_OK):

        print(f"WARNING: No write permission to log directory: {log_dir}")

        # Try to fix permissions

        try:

            os.chmod(log_dir, 0o755)

            print(f"Changed permissions on log directory")

        except Exception as perm_e:

            print(f"Failed to set directory permissions: {perm_e}")

    

    # Try to create a test file to verify we have write access

    test_file = os.path.join(log_dir, 'test_write.tmp')

    try:

        with open(test_file, 'w') as f:

            f.write("Test write access\n")

            f.flush()

        os.unlink(test_file)  # Remove test file

        print(f"Successfully verified write access to directory")

    except Exception as access_e:

        print(f"WARNING: Cannot write to directory: {access_e}")

    

    # Delete existing log file to start fresh

    if os.path.exists(log_file):

        try:

            os.unlink(log_file)

            print(f"Removed existing log file")

        except Exception as del_e:

            print(f"Warning: Could not remove existing log file: {del_e}")

    

    # Create initial log file with test content

    print(f"Creating new log file at: {log_file}")

    try:

        # First try with unbuffered mode

        with open(log_file, 'w', buffering=0) as f:

            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            header = f"=== LOG FILE CREATED AT {timestamp} ===\n"

            f.write(header)

            f.write(f"{timestamp} - INFO - Log file initialized with unbuffered writing\n")

            f.write(f"{timestamp} - WARNING - Test warning message\n")

            f.write(f"{timestamp} - ERROR - Test error message\n")

            print(f"Created log file with UNBUFFERED writing")

            try:

                os.fsync(f.fileno())

                print("Forced sync to disk with fsync")

            except Exception as sync_e:

                print(f"Warning: Could not fsync: {sync_e}")

    except Exception as unbuf_e:

        print(f"Warning: Could not create file with unbuffered mode: {unbuf_e}")

        # Fallback to line-buffered mode

        try:

            with open(log_file, 'w', buffering=1) as f:

                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                header = f"=== LOG FILE CREATED AT {timestamp} ===\n"

                f.write(header)

                f.write(f"{timestamp} - INFO - Log file initialized with line buffering\n")

                f.write(f"{timestamp} - WARNING - Test warning message\n")

                f.write(f"{timestamp} - ERROR - Test error message\n")

                f.flush()

                print("Created log file with line buffering")

                try:

                    os.fsync(f.fileno())

                except Exception:

                    pass

        except Exception as line_buf_e:

            print(f"Warning: Could not create file with line buffering: {line_buf_e}")

            # Final fallback to default buffering

            with open(log_file, 'w') as f:

                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                header = f"=== LOG FILE CREATED AT {timestamp} ===\n"

                f.write(header)

                f.write(f"{timestamp} - INFO - Log file initialized with default buffering\n")

                f.write(f"{timestamp} - WARNING - Test warning message\n")

                f.write(f"{timestamp} - ERROR - Test error message\n")

                f.flush()

                print("Created log file with default buffering and flush")

    

    # Set permissive file permissions to ensure it's writable

    try:

        os.chmod(log_file, 0o666)  # Read/write for everyone

        print(f"Set log file permissions to 666")

    except Exception as e:

        print(f"Warning: Could not set file permissions: {e}")

    

    # Verify the file was created successfully

    if os.path.exists(log_file):

        file_size = os.path.getsize(log_file)

        print(f"Log file exists with size: {file_size} bytes")

        if file_size == 0:

            print("WARNING: Log file exists but is empty! Check permissions and disk space.")

    else:

        print("ERROR: Failed to create log file after multiple attempts!")

    

    # Verify the file was created with content

    if os.path.exists(log_file):

        try:

            file_size = os.path.getsize(log_file)

            print(f"Log file exists with size: {file_size} bytes")

            if file_size > 0:

                print("Log file has content - success!")

                # Read and print first few lines to verify content

                with open(log_file, 'r') as f:

                    first_lines = f.read(200)

                    print(f"Log file preview: {first_lines[:100]}...")

            else:

                print("WARNING: Log file exists but is empty! Will try direct write.")

                # Try direct write one more time

                with open(log_file, 'w') as f:

                    f.write(f"EMERGENCY: Direct write test at {datetime.now()}\n")

                    f.flush()

        except Exception as verify_e:

            print(f"Error verifying log file: {verify_e}")

    else:

        print("ERROR: Log file does not exist after creation attempts!")



    # Create a custom file handler with aggressive flushing

    try:

        # Define a custom file handler class with forced flushing

        class ImmediateFileHandler(logging.FileHandler):

            def __init__(self, filename, mode='a', encoding=None, delay=False):

                super().__init__(filename, mode, encoding, delay)

                

            def emit(self, record):

                """Override emit to force flush after every log"""

                super().emit(record)

                self.flush()

                try:

                    if hasattr(self.stream, 'fileno'):

                        os.fsync(self.stream.fileno())

                except (OSError, AttributeError):

                    pass

        

        # Create our custom handler

        file_handler = ImmediateFileHandler(log_file, mode='a', encoding='utf-8', delay=False)

        file_handler.setLevel(logging.DEBUG)

        file_handler.setFormatter(formatter)

        

        # Add to logger

        logger.addHandler(file_handler)

        print("Added custom file handler with aggressive flushing")

    except Exception as e:

        print(f"ERROR: Could not create file handler: {e}")

        # Continue with console-only logging

    

    # Backup direct writing approach for logging

    def direct_log(level, message):

        """Direct write to log file as fallback"""

        try:

            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            with open(log_file, 'a', buffering=0) as f:

                f.write(f"{timestamp} - {level} - {message}\n")

        except Exception:

            pass

    

    # Write a complete series of test messages through the logger

    print("Writing test log messages...")

    # Use a unique timestamp to make these logs identifiable

    test_timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

    logger.info(f"===== LOGGER TEST - INFO LEVEL MESSAGE at {test_timestamp} =====")

    logger.debug(f"===== LOGGER TEST - DEBUG LEVEL MESSAGE at {test_timestamp} =====")

    logger.warning(f"===== LOGGER TEST - WARNING LEVEL MESSAGE at {test_timestamp} =====")

    logger.error(f"===== LOGGER TEST - ERROR LEVEL MESSAGE at {test_timestamp} =====")

    

    # Also write directly to file to ensure we have content

    try:

        with open(log_file, 'a') as f:

            f.write(f"{test_timestamp} - DIRECT - Direct write test to ensure file is writable\n")

            f.flush()

    except Exception as direct_e:

        print(f"Direct write failed: {direct_e}")

    

    # Force flush all handlers

    for handler in logger.handlers:

        if hasattr(handler, 'flush'):

            try:

                handler.flush()

                print(f"Flushed handler: {handler}")

            except Exception as e:

                print(f"Error flushing handler: {e}")

    

    # Verify log file has content after logger writes

    try:

        if os.path.exists(log_file):

            new_size = os.path.getsize(log_file)

            print(f"Log file size after test messages: {new_size} bytes")

            

            if new_size > 0:

                # Read and print the most recent lines to verify content

                with open(log_file, 'r') as f:

                    lines = f.readlines()

                    if lines:

                        last_lines = lines[-5:] if len(lines) >= 5 else lines

                        print(f"Last {len(last_lines)} log file lines:")

                        for line in last_lines:

                            print(f"  {line.strip()}")

                    else:

                        print("WARNING: Log file is empty despite having size > 0")

            else:

                print("WARNING: Log file has zero size despite write attempts!")

                # Emergency write with different approach

                try:

                    import subprocess

                    subprocess.run(['echo', f'EMERGENCY: Log write via echo at {datetime.now()}'], 

                                   stdout=open(log_file, 'w'))

                    print("Attempted emergency write via subprocess")

                except Exception as emergency_e:

                    print(f"Emergency write failed: {emergency_e}")

        else:

            print("ERROR: Log file doesn't exist after writes!")

    except Exception as e:

        print(f"Error verifying log file: {e}")

    

    print("Logging system setup complete")

    

except Exception as setup_error:

    print(f"ERROR during logging setup: {setup_error}")

    # Ensure we at least have console logging

    if not logger.handlers:

        logger.addHandler(console_handler)

    

except Exception as e:

    print(f"ERROR setting up logging: {str(e)}")

    # Fallback to console-only logging

    console_handler = logging.StreamHandler()

    console_handler.setFormatter(formatter)

    logger.addHandler(console_handler)

    logger.error(f"Failed to initialize file logging: {str(e)}")

    

    # Create console handler with a higher log level

    console_handler = logging.StreamHandler()

    console_handler.setLevel(logging.INFO)

    console_handler.setFormatter(formatter)

    

    # Add the handlers to the logger

    logger.addHandler(file_handler)

    logger.addHandler(console_handler)

    

    # Log startup messages to verify logging is working

    print("Writing test log messages...")

    

    # Add a special marker for easy identification in the log file

    startup_marker = "=" * 50

    logger.info(f"{startup_marker}")

    logger.info(f"IDS/IPS GUI logging initialized - Writing to {log_file}")

    logger.info(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}")

    logger.debug("Debug logging is enabled")

    logger.warning("Test warning message")

    logger.error("Test error message")

    logger.critical("Test critical message")

    logger.info(f"{startup_marker}")

    

    # Also write directly to the file as a fallback

    try:

        with open(log_file, 'a', buffering=0) as direct_file:

            direct_file.write(f"DIRECT WRITE: GUI started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}\n")

            direct_file.flush()

            os.fsync(direct_file.fileno())

    except Exception as direct_e:

        print(f"Error in direct startup write: {direct_e}")

    

    # Force flush all handlers to make sure messages are written

    print("Forcing flush of all handlers...")

    for handler in logger.handlers:

        if hasattr(handler, 'flush'):

            try:

                handler.flush()

                print(f"Flushed handler: {handler}")

            except Exception as e:

                print(f"Failed to flush handler: {e}")

    

    # Verify log file exists and has content

    try:

        if os.path.exists(log_file):

            size = os.path.getsize(log_file)

            print(f"Log file exists with size: {size} bytes")

            if size == 0:

                print("WARNING: Log file exists but is empty!")

                # Try direct write again

                with open(log_file, 'w') as f:

                    f.write("Emergency direct write to log file\n")

                    f.flush()

            else:

                # Read the first few lines to verify content

                with open(log_file, 'r') as f:

                    first_lines = f.read(500)

                    print(f"Log file content preview: {first_lines[:100]}...")

        else:

            print(f"ERROR: Log file {log_file} does not exist after logging!")

    except Exception as verify_e:

        print(f"Error verifying log file: {str(verify_e)}")

except Exception as e:

    print(f"Error setting up logging: {str(e)}")

    # Set up a basic console logger if file logging fails

    console_only = logging.StreamHandler()

    console_only.setFormatter(formatter)

    logger.addHandler(console_only)

    logger.error(f"Failed to initialize file logging: {str(e)}")











# Custom event class for communicating from IDS/IPS to GUI







class IDSEvent:







    """Event class for communication between IDS/IPS system and GUI"""







    







    # Event types







    ALERT = "alert"         # Security alert







    PACKET = "packet"       # Packet processed







    STATUS = "status"       # Status update







    LOG = "log"             # Log message







    STATS = "stats"         # Statistics update







    







    def __init__(self, event_type, data=None):







        self.event_type = event_type







        self.timestamp = datetime.now()







        self.data = data























class CustomIDSSystem(IDSSystem):







    """Extended IDSSystem class that communicates with the GUI"""







    







    def __init__(self, interface, mode="ids", event_queue=None):







        super().__init__(interface, mode)







        self.event_queue = event_queue







        self.packet_buffer = []







        self.buffer_size = 100  # Number of packets to keep in buffer







        







    def _process_packet(self, packet):

        """Process a packet based on current mode (IDS/IPS)"""

        

        

        # Use the appropriate mode-specific method

        if self.mode == "ids":

            self._process_packet_ids(packet)

        else:  # IPS mode

            self._process_packet_ips(packet)

    

    def _process_packet_ids(self, packet):

        """Process a packet in IDS mode (detection only)"""

        

        print("Processing packet in IDS mode")

        try:

            from scapy.all import IP



            # Skip if packet doesn't have IP layer

            if not packet.haslayer(IP):

                return



            # Increment packet count for stats (for packet rate graph)

            self.stats["packets_processed"] = self.stats.get("packets_processed", 0) + 1

            src_ip = packet[IP].src

            dst_ip = packet[IP].dst

            

            



            # Always send packet info to GUI

            if self.event_queue:

                packet_info = {

                    "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],

                    "protocol": self._get_protocol(packet),

                    "src_ip": src_ip,

                    "dst_ip": dst_ip,

                    "length": len(packet) if hasattr(packet, '__len__') else 0,

                }

                self.packet_buffer.append(packet_info)

                if len(self.packet_buffer) > self.buffer_size:

                    self.packet_buffer.pop(0)

                    

                

                self.event_queue.put(IDSEvent(IDSEvent.PACKET, packet_info))

                

                # Send stats event periodically

                if self.stats["packets_processed"] % 10 == 0:

                    

                    self.event_queue.put(IDSEvent(IDSEvent.STATS, self.stats.copy()))



            # Analyze the packet ONCE (do not call super!)

            matched_rules = self.detection_engine.analyze_packet(packet)



            # Send alert event if rules matched

            if matched_rules and self.event_queue:

                self.stats["alerts_triggered"] = self.stats.get("alerts_triggered", 0) + 1

                

                # Create alert info

                alert_info = {

                    "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],

                    "src_ip": src_ip,

                    "dst_ip": dst_ip,

                    "rules": [rule.name for rule in matched_rules],

                    "severity": max([rule.severity for rule in matched_rules], key=lambda x: ["low", "medium", "high", "critical"].index(x) if x in ["low", "medium", "high", "critical"] else 0),

                    "description": ", ".join([rule.description for rule in matched_rules]),

                }

                

                # In IDS mode, we DON'T block IPs - only detect and alert

                

                # We don't call block_ip in IDS mode

                

                

                

                self.event_queue.put(IDSEvent(IDSEvent.ALERT, alert_info))

                



        except Exception as e:

            logger.error(f"Error in GUI packet processing: {str(e)}")

            import traceback

            logger.error(traceback.format_exc())



    # ... (rest of the class remains the same)





    def _process_packet_ips(self, packet):

        """Process a packet in IPS mode (detection and prevention)"""

        

        

        try:

            from scapy.all import IP

            

            # Skip if packet doesn't have IP layer

            if not packet.haslayer(IP):

                return

                

            # Increment packet count for stats

            self.stats["packets_processed"] = self.stats.get("packets_processed", 0) + 1

            src_ip = packet[IP].src

            dst_ip = packet[IP].dst

            

            

            

            # Always send packet info to GUI first

            if self.event_queue:

                packet_info = {

                    "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],

                    "protocol": self._get_protocol(packet),

                    "src_ip": src_ip,

                    "dst_ip": dst_ip,

                    "length": len(packet) if hasattr(packet, '__len__') else 0,

                }

                self.packet_buffer.append(packet_info)

                if len(self.packet_buffer) > self.buffer_size:

                    self.packet_buffer.pop(0)

                    

                

                self.event_queue.put(IDSEvent(IDSEvent.PACKET, packet_info))

                

                # Send stats event periodically

                if self.stats["packets_processed"] % 10 == 0:

                    

                    self.event_queue.put(IDSEvent(IDSEvent.STATS, self.stats.copy()))



            # Analyze for potential threats

            matched_rules = self.detection_engine.analyze_packet(packet)

            blocked = False

            

            if matched_rules:

                self.stats["alerts_triggered"] = self.stats.get("alerts_triggered", 0) + 1

                rule_names = ', '.join([rule.name for rule in matched_rules])

                

                # Block if any rule is high/critical in IPS mode

                if any(rule.severity in ["high", "critical"] for rule in matched_rules):

                    

                    # Use direct iptables blocking instead of NFQueue

                    if self.detection_engine.block_ip(src_ip):

                        self.stats["packets_blocked"] = self.stats.get("packets_blocked", 0) + 1

                        logger.info(f"Blocked IP {src_ip} due to detected threat.")

                        blocked = True

                

                # Send alert to GUI if we have an event queue

                if self.event_queue:

                    alert_info = {

                        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],

                        "src_ip": src_ip,

                        "dst_ip": dst_ip,

                        "rules": [rule.name for rule in matched_rules],

                        "severity": max([rule.severity for rule in matched_rules], key=lambda x: ["low", "medium", "high", "critical"].index(x) if x in ["low", "medium", "high", "critical"] else 0),

                        "description": ", ".join([rule.description for rule in matched_rules]),

                        "blocked": blocked

                    }

                    

                    

                    self.event_queue.put(IDSEvent(IDSEvent.ALERT, alert_info))

                    

                    

                    # Send stats event periodically in IPS mode too

                    if self.stats["packets_processed"] % 10 == 0:

                        

                        self.event_queue.put(IDSEvent(IDSEvent.STATS, self.stats.copy()))

                    

                    if blocked:

                        # Also update blocked IPs in GUI

                        if hasattr(self, 'blocked_ips'):

                            self.blocked_ips.add(src_ip)



        except Exception as e:

            logger.error(f"Error in GUI IPS packet processing: {str(e)}")

            import traceback

            logger.error(traceback.format_exc())







    







    def _get_protocol(self, packet):







        """Determine the protocol of a packet"""







        if hasattr(packet, 'haslayer'):







            if packet.haslayer('TCP'):







                return "TCP"







            elif packet.haslayer('UDP'):







                return "UDP"







            elif packet.haslayer('ICMP'):







                return "ICMP"







            elif packet.haslayer('IP'):







                return "IP"







        return "Unknown"























class IDSIPSGui:



    def save_advanced_notification(self):

        from tkinter import messagebox

        import json, os

        # Gather values from GUI variables

        data = {

            "email_enabled": bool(self.email_enabled.get()) if hasattr(self, "email_enabled") else False,

            "smtp_server": self.smtp_server.get() if hasattr(self, "smtp_server") else "",

            "smtp_port": self.smtp_port.get() if hasattr(self, "smtp_port") else 587,

            "smtp_username": self.smtp_username.get() if hasattr(self, "smtp_username") else "",

            "smtp_password": self.smtp_password.get() if hasattr(self, "smtp_password") else "",

            "smtp_to": self.smtp_to.get() if hasattr(self, "smtp_to") else "",

            "email_min_severity": self.email_min_severity.get() if hasattr(self, "email_min_severity") else "high",

            "email_cooldown": self.email_cooldown.get() if hasattr(self, "email_cooldown") else 5

        }

        try:

            fname = os.path.join(os.path.dirname(os.path.abspath(__file__)), "advanced_notifications.json")

            with open(fname, "w") as f:

                json.dump(data, f, indent=2)

            messagebox.showinfo("Advanced Notification", f"Advanced notification settings saved to:\n{fname}")

        except Exception as e:

            messagebox.showerror("Save Error", f"Could not save advanced notification settings:\n{e}")



    def load_advanced_notification(self):

        from tkinter import messagebox

        import json, os

        fname = os.path.join(os.path.dirname(os.path.abspath(__file__)), "advanced_notifications.json")

        try:

            with open(fname, "r") as f:

                data = json.load(f)

            # Set values to GUI variables

            if "email_enabled" in data and hasattr(self, "email_enabled"):

                self.email_enabled.set(data["email_enabled"])

            if "smtp_server" in data and hasattr(self, "smtp_server"):

                self.smtp_server.set(data["smtp_server"])

            if "smtp_port" in data and hasattr(self, "smtp_port"):

                self.smtp_port.set(data["smtp_port"])

            if "smtp_username" in data and hasattr(self, "smtp_username"):

                self.smtp_username.set(data["smtp_username"])

            if "smtp_password" in data and hasattr(self, "smtp_password"):

                self.smtp_password.set(data["smtp_password"])

            if "smtp_to" in data and hasattr(self, "smtp_to"):

                self.smtp_to.set(data["smtp_to"])

            if "email_min_severity" in data and hasattr(self, "email_min_severity"):

                self.email_min_severity.set(data["email_min_severity"])

            if "email_cooldown" in data and hasattr(self, "email_cooldown"):

                self.email_cooldown.set(data["email_cooldown"])

            messagebox.showinfo("Advanced Notification", f"Advanced notification settings loaded from:\n{fname}")

        except Exception as e:

            messagebox.showerror("Load Error", f"Could not load advanced notification settings:\n{e}")



    def show_help(self):



        from tkinter import messagebox



        messagebox.showinfo("Help", "Help documentation is not implemented yet.")







    def show_about(self):



        from tkinter import messagebox



        messagebox.showinfo("About", "Python IDS/IPS System\nVersion 1.0")







    def browse_log_file(self):

        """Open a file dialog to select a log/config file and update entry."""

        from tkinter import filedialog

        filetypes = [("Log/config Files", "*.log *.json *.txt"), ("All files", "*.*")]

        filename = filedialog.asksaveasfilename(

            title="Select Log or Config File",

            initialfile=self.config_log_file.get(),

            filetypes=filetypes

        )

        if filename:

            self.config_log_file.set(filename)



    def save_configuration(self):

        """Save configuration using the GUI (calls save_config)"""

        self.save_config()



    def reset_configuration(self):

        """Reset configuration to defaults using the GUI (calls reset_to_defaults)"""

        self.reset_to_defaults()



    def reset_to_defaults(self):

        """Reset all configuration fields in the GUI to their default values."""

        # Set sensible defaults here. Adjust as needed.

        if hasattr(self, 'interface_var') and self.interfaces:

            self.interface_var.set(self.interfaces[0])

        if hasattr(self, 'mode_var'):

            self.mode_var.set('ids')

        if hasattr(self, 'config_log_level'):

            self.config_log_level.set('INFO')

        if hasattr(self, 'config_port_scan_threshold'):

            self.config_port_scan_threshold.set(100)

        if hasattr(self, 'config_dos_threshold'):

            self.config_dos_threshold.set(200)

        if hasattr(self, 'config_timeframe'):

            self.config_timeframe.set(60)

        if hasattr(self, 'blocked_ips'):

            self.blocked_ips.clear()

            self.update_blocked_ips_display()

        # Add any additional config fields here

        from tkinter import messagebox

        messagebox.showinfo("Configuration Reset", "Configuration has been reset to defaults.")







    def network_scan(self):

        """Scan the local subnet for live hosts (via ARP or ping), display results in a pop-up table."""

        import threading

        from tkinter import Toplevel, ttk, messagebox



        def scan():

            try:

                # --- Resilient IP detection ---

                hostname = None

                local_ip = None

                net = None

                error_msgs = []

                try:

                    hostname = socket.gethostname()

                    local_ip = socket.gethostbyname(hostname)

                    # ignore localhost and fallback below if still 127.0...

                    if local_ip.startswith("127.") or not local_ip:

                        raise Exception("Detected 127.x.x.x (localhost) or empty. Fallback needed.")

                except Exception as e:

                    error_msgs.append(f"Failed to get IP via hostname ({e})")

                    # Fallback: try interfaces

                    try:

                        interfaces = self.get_network_interfaces()

                        for iface in interfaces:

                            # Heuristic: ignore loopback, get first non-local

                            if iface not in ["lo", "lo0", "docker0"]:

                                try:

                                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

                                    s.connect(("8.8.8.8", 80))

                                    local_ip = s.getsockname()[0]

                                    s.close()

                                    if local_ip and not local_ip.startswith("127."):

                                        break

                                except Exception:

                                    continue

                    except Exception as ie:

                        error_msgs.append(f"Failed interface fallback: {ie}")



                if not local_ip:

                    error_msgs.append("Could not reliably detect a local IP address. Defaulting to 127.0.0.1/24 for test purposes.")

                    local_ip = "127.0.0.1"

                cidr = local_ip + "/24"  # Assume /24 for simplicity, still

                try:

                    net = ipaddress.IPv4Network(cidr, strict=False)

                except Exception as net_e:

                    messagebox.showerror("Network Scan Error", f"Cannot determine local network: {net_e}\n\n"+"; ".join(error_msgs))

                    return



                # --- Try ARP scan, catch and show all errors ---

                results = []

                try:

                    try:

                        from scapy.all import ARP, Ether, srp, conf

                        # Suppress scapy output

                        conf.verb = 0

                        arp = ARP(pdst=str(net))

                        ether = Ether(dst="ff:ff:ff:ff:ff:ff")

                        pkt = ether / arp

                        ans, _ = srp(pkt, timeout=2, retry=1)

                        for snd, rcv in ans:

                            results.append((rcv.psrc, rcv.hwsrc))

                    except ImportError:

                        raise ImportError("Scapy not available—falling back to ping sweep!")

                except Exception as arp_error:

                    error_msgs.append(f"ARP scan failed: {arp_error}")

                    results = []

                    # --- Fallback: Ping sweep ---

                    try:

                        for ip in net.hosts():

                            ip_str = str(ip)

                            try:

                                if sys.platform.startswith('win'):  # Windows ping

                                    ping = subprocess.run(["ping", "-n", "1", "-w", "200", ip_str],

                                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)

                                else:  # Linux/mac

                                    ping = subprocess.run(["ping", "-c", "1", "-W", "1", ip_str],

                                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)

                                if ping.returncode == 0:

                                    results.append((ip_str, "N/A"))

                            except Exception as ping_e:

                                continue  # Silently skip failed pings

                    except Exception as sweep_e:

                        messagebox.showerror("Network Scan Error", f"ARP scan and ping sweep failed: {arp_error}; {sweep_e}\n\n" + "; ".join(error_msgs))

                        return



                # --- Show results ---

                def show_result_popup():

                    popup = Toplevel(self.root)

                    popup.title("Network Scan Results")

                    tree = ttk.Treeview(popup, columns=("IP Address", "MAC Address"), show="headings")

                    tree.heading("IP Address", text="IP Address")

                    tree.heading("MAC Address", text="MAC Address")

                    tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)



                    for ip, mac in results:

                        tree.insert("", tk.END, values=(ip, mac))

                    if not results:

                        messagebox.showinfo("Network Scan", f"No live hosts found on {net}.\n\n{' '.join(error_msgs) if error_msgs else ''}")

                    ttk.Button(popup, text="Close", command=popup.destroy).pack(pady=8)



                show_result_popup()

            except Exception as fatal_scan_error:

                # Fatal error in any scanning logic—show but do not crash app

                messagebox.showerror("Network Scan Error", f"An unexpected error occurred while scanning: {fatal_scan_error}")

        threading.Thread(target=scan, daemon=True).start()



    def get_network_interfaces(self):



        import platform



        import os



        interfaces = []



        system = platform.system()



        if system == "Windows":



            try:



                import psutil



                interfaces = list(psutil.net_if_addrs().keys())



            except ImportError:



                interfaces = []



        else:



            # For Linux and macOS



            try:



                with os.popen('ls /sys/class/net') as f:



                    interfaces = f.read().split()



            except Exception:



                interfaces = []



        return interfaces











    """Main GUI class for the IDS/IPS system"""







    







    def __init__(self, root):







        self.root = root







        self.root.title("Python IDS/IPS System")







        self.root.geometry("1200x800")







        self.root.minsize(1000, 700)







        







        # Set up styles







        self.style = ttk.Style()







        self.style.configure("TNotebook.Tab", padding=[10, 5])







        self.style.configure("Alert.TFrame", background="#ffcccc")







        self.style.configure("Normal.TFrame", background="#f0f0f0")







        







        # Create event queue for communication







        self.event_queue = queue.Queue()







        







        # Variables for IDS/IPS system







        self.ids_system = None







        self.system_thread = None







        self.running = False







        







        # Statistics and data







        self.alerts = []







        self.blocked_ips = set()







        self.packet_count = 0







        self.alert_count = 0







        self.blocked_count = 0







        







        # Interface detection







        self.interfaces = self.get_network_interfaces()







        







        # Data for graphs







        self.packet_times = []







        self.packet_counts = []







        self.alert_counts = []







        







        # Set up the GUI components







        self.create_menu()







        self.create_notebook()







        







        # Set up the event processor







        self.root.after(100, self.process_events)







    







    def create_menu(self):







        """Create the application menu"""







        self.menu_bar = tk.Menu(self.root)







        







        # File menu







        file_menu = tk.Menu(self.menu_bar, tearoff=0)







        file_menu.add_command(label="Save Configuration", command=self.save_config)







        file_menu.add_command(label="Load Configuration", command=self.load_config)







        file_menu.add_separator()







        file_menu.add_command(label="Exit", command=self.on_exit)







        self.menu_bar.add_cascade(label="File", menu=file_menu)







        







        # Tools menu







        tools_menu = tk.Menu(self.menu_bar, tearoff=0)







        tools_menu.add_command(label="Network Scan", command=self.network_scan)







        tools_menu.add_command(label="Export Logs", command=self.export_logs)







        tools_menu.add_command(label="Clear All Data", command=self.clear_data)







        self.menu_bar.add_cascade(label="Tools", menu=tools_menu)







        







        # Help menu







        help_menu = tk.Menu(self.menu_bar, tearoff=0)







        help_menu.add_command(label="Help", command=self.show_help)







        help_menu.add_command(label="About", command=self.show_about)







        self.menu_bar.add_cascade(label="Help", menu=help_menu)







        







        self.root.config(menu=self.menu_bar)







    







    def create_notebook(self):







        """Create the main notebook with tabs"""







        self.notebook = ttk.Notebook(self.root)







        self.notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Create each tab







        self.create_dashboard_tab()







        self.create_alerts_tab()







        self.create_packets_tab()







        self.create_ip_management_tab()







        self.create_logs_tab()







        self.create_graphs_tab()







        self.create_config_tab()







    







    def create_dashboard_tab(self):







        """Create the dashboard tab with controls and status"""







        dashboard_frame = ttk.Frame(self.notebook)







        self.notebook.add(dashboard_frame, text="Dashboard")







        







        # Split into left and right panels







        left_panel = ttk.Frame(dashboard_frame)







        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        right_panel = ttk.Frame(dashboard_frame)







        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Control panel (left side)







        control_frame = ttk.LabelFrame(left_panel, text="System Control")







        control_frame.pack(fill=tk.X, padx=5, pady=5)







        







        # Interface selection







        ttk.Label(control_frame, text="Network Interface:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)







        self.interface_var = tk.StringVar()







        if self.interfaces:







            self.interface_var.set(self.interfaces[0])







        interface_combo = ttk.Combobox(control_frame, textvariable=self.interface_var, values=self.interfaces)







        interface_combo.grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)







        







        # Mode selection







        ttk.Label(control_frame, text="Mode:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)







        self.mode_var = tk.StringVar(value="ids")







        mode_frame = ttk.Frame(control_frame)







        mode_frame.grid(row=1, column=1, sticky=tk.W, padx=5, pady=5)







        ttk.Radiobutton(mode_frame, text="IDS (Detection Only)", variable=self.mode_var, value="ids").pack(side=tk.LEFT)







        ttk.Radiobutton(mode_frame, text="IPS (Prevention)", variable=self.mode_var, value="ips").pack(side=tk.LEFT)







        







        # Start/Stop button







        self.start_button = ttk.Button(control_frame, text="Start System", command=self.toggle_system)







        self.start_button.grid(row=2, column=0, columnspan=2, pady=10)







        







        # Status display







        status_frame = ttk.LabelFrame(left_panel, text="System Status")







        status_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Status indicators







        ttk.Label(status_frame, text="Status:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)







        self.status_label = ttk.Label(status_frame, text="Stopped", foreground="red")







        self.status_label.grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Mode:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)







        self.mode_label = ttk.Label(status_frame, text="N/A")







        self.mode_label.grid(row=1, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Interface:").grid(row=2, column=0, sticky=tk.W, padx=5, pady=5)







        self.interface_label = ttk.Label(status_frame, text="N/A")







        self.interface_label.grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Uptime:").grid(row=3, column=0, sticky=tk.W, padx=5, pady=5)







        self.uptime_label = ttk.Label(status_frame, text="00:00:00")







        self.uptime_label.grid(row=3, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Packets Processed:").grid(row=4, column=0, sticky=tk.W, padx=5, pady=5)







        self.packets_label = ttk.Label(status_frame, text="0")







        self.packets_label.grid(row=4, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Alerts Triggered:").grid(row=5, column=0, sticky=tk.W, padx=5, pady=5)







        self.alerts_label = ttk.Label(status_frame, text="0")







        self.alerts_label.grid(row=5, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(status_frame, text="Packets Blocked:").grid(row=6, column=0, sticky=tk.W, padx=5, pady=5)







        self.blocked_label = ttk.Label(status_frame, text="0")







        self.blocked_label.grid(row=6, column=1, sticky=tk.W, padx=5, pady=5)







        







        # Recent activity (right side)







        activity_frame = ttk.LabelFrame(right_panel, text="Recent Activity")







        activity_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Recent alerts







        ttk.Label(activity_frame, text="Recent Alerts:", font=("TkDefaultFont", 10, "bold")).pack(anchor=tk.W, padx=5, pady=5)







        self.recent_alerts_text = scrolledtext.ScrolledText(activity_frame, height=10, width=70, wrap=tk.WORD)







        self.recent_alerts_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        self.recent_alerts_text.config(state=tk.DISABLED)







        







        # Recent packets







        ttk.Label(activity_frame, text="Recent Packets:", font=("TkDefaultFont", 10, "bold")).pack(anchor=tk.W, padx=5, pady=5)







        self.recent_packets_text = scrolledtext.ScrolledText(activity_frame, height=10, width=70, wrap=tk.WORD)







        self.recent_packets_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        self.recent_packets_text.config(state=tk.DISABLED)







    







    def create_alerts_tab(self):







        """Create the alerts tab with detected threats"""







        alerts_frame = ttk.Frame(self.notebook)







        self.notebook.add(alerts_frame, text="Alerts")







        







        # Filter frame







        filter_frame = ttk.Frame(alerts_frame)







        filter_frame.pack(fill=tk.X, padx=5, pady=5)







        







        ttk.Label(filter_frame, text="Filter by severity:").pack(side=tk.LEFT, padx=5)







        self.severity_var = tk.StringVar(value="all")







        severity_combo = ttk.Combobox(filter_frame, textvariable=self.severity_var, 







                                     values=["all", "low", "medium", "high", "critical"])







        severity_combo.pack(side=tk.LEFT, padx=5)







        severity_combo.bind("<<ComboboxSelected>>", self.filter_alerts)







        







        ttk.Button(filter_frame, text="Clear Alerts", command=self.clear_alerts).pack(side=tk.RIGHT, padx=5)







        







        # Alerts table







        columns = ("timestamp", "severity", "rule_name", "description", "src_ip", "dst_ip")







        self.alerts_tree = ttk.Treeview(alerts_frame, columns=columns, show="headings")







        







        # Define column headings







        self.alerts_tree.heading("timestamp", text="Time")







        self.alerts_tree.heading("severity", text="Severity")







        self.alerts_tree.heading("rule_name", text="Rule")







        self.alerts_tree.heading("description", text="Description")







        self.alerts_tree.heading("src_ip", text="Source IP")







        self.alerts_tree.heading("dst_ip", text="Destination IP")







        







        # Define column widths







        self.alerts_tree.column("timestamp", width=150)







        self.alerts_tree.column("severity", width=80)







        self.alerts_tree.column("rule_name", width=150)







        self.alerts_tree.column("description", width=300)







        self.alerts_tree.column("src_ip", width=120)







        self.alerts_tree.column("dst_ip", width=120)







        







        # Add scrollbar







        scrollbar = ttk.Scrollbar(alerts_frame, orient=tk.VERTICAL, command=self.alerts_tree.yview)







        self.alerts_tree.configure(yscroll=scrollbar.set)







        







        # Pack the treeview and scrollbar







        self.alerts_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=0, pady=5)







        







        # Add context menu







        self.alerts_context_menu = tk.Menu(self.alerts_tree, tearoff=0)







        self.alerts_context_menu.add_command(label="Block IP", command=self.block_selected_ip)







        self.alerts_context_menu.add_command(label="Copy IP", command=lambda: self.copy_to_clipboard(self.get_selected_ip()))







        self.alerts_context_menu.add_separator()







        self.alerts_context_menu.add_command(label="View Details", command=self.show_alert_details)







        







        self.alerts_tree.bind("<Button-3>", self.show_alerts_context_menu)







    







    def create_packets_tab(self):







        """Create the packets tab with packet analysis"""







        packets_frame = ttk.Frame(self.notebook)







        self.notebook.add(packets_frame, text="Packets")







        







        # Filter frame







        filter_frame = ttk.Frame(packets_frame)







        filter_frame.pack(fill=tk.X, padx=5, pady=5)







        







        ttk.Label(filter_frame, text="Filter by protocol:").pack(side=tk.LEFT, padx=5)







        self.protocol_var = tk.StringVar(value="all")







        protocol_combo = ttk.Combobox(filter_frame, textvariable=self.protocol_var, 







                                     values=["all", "TCP", "UDP", "ICMP", "IP"])







        protocol_combo.pack(side=tk.LEFT, padx=5)







        protocol_combo.bind("<<ComboboxSelected>>", self.filter_packets)







        







        ttk.Label(filter_frame, text="Filter by IP:").pack(side=tk.LEFT, padx=5)







        self.ip_filter_var = tk.StringVar()







        ip_entry = ttk.Entry(filter_frame, textvariable=self.ip_filter_var, width=15)







        ip_entry.pack(side=tk.LEFT, padx=5)







        







        ttk.Button(filter_frame, text="Apply Filter", command=self.filter_packets).pack(side=tk.LEFT, padx=5)







        ttk.Button(filter_frame, text="Clear Filters", command=self.clear_packet_filters).pack(side=tk.LEFT, padx=5)







        







        # Packets table







        columns = ("timestamp", "protocol", "src_ip", "dst_ip", "length", "info")







        self.packets_tree = ttk.Treeview(packets_frame, columns=columns, show="headings")







        







        # Define column headings







        self.packets_tree.heading("timestamp", text="Time")







        self.packets_tree.heading("protocol", text="Protocol")







        self.packets_tree.heading("src_ip", text="Source IP")







        self.packets_tree.heading("dst_ip", text="Destination IP")







        self.packets_tree.heading("length", text="Length")







        self.packets_tree.heading("info", text="Info")







        







        # Define column widths







        self.packets_tree.column("timestamp", width=150)







        self.packets_tree.column("protocol", width=80)







        self.packets_tree.column("src_ip", width=150)







        self.packets_tree.column("dst_ip", width=150)







        self.packets_tree.column("length", width=80)







        self.packets_tree.column("info", width=300)







        







        # Add scrollbar







        scrollbar = ttk.Scrollbar(packets_frame, orient=tk.VERTICAL, command=self.packets_tree.yview)







        self.packets_tree.configure(yscroll=scrollbar.set)







        







        # Pack the treeview and scrollbar







        self.packets_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=0, pady=5)







        







        # Add context menu







        self.packets_context_menu = tk.Menu(self.packets_tree, tearoff=0)







        self.packets_context_menu.add_command(label="Block IP", command=self.block_selected_packet_ip)







        self.packets_context_menu.add_command(label="Copy IP", command=lambda: self.copy_to_clipboard(self.get_selected_packet_ip()))







        







        self.packets_tree.bind("<Button-3>", self.show_packets_context_menu)







    







    def create_ip_management_tab(self):







        """Create the IP management tab"""







        ip_frame = ttk.Frame(self.notebook)







        self.notebook.add(ip_frame, text="IP Management")







        







        # Split into left and right panels







        left_panel = ttk.Frame(ip_frame)







        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        right_panel = ttk.Frame(ip_frame)







        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Blocked IPs list (left side)







        blocked_frame = ttk.LabelFrame(left_panel, text="Blocked IPs")







        blocked_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Blocked IPs table







        columns = ("ip", "reason", "timestamp")







        self.blocked_tree = ttk.Treeview(blocked_frame, columns=columns, show="headings")







        







        # Define column headings







        self.blocked_tree.heading("ip", text="IP Address")







        self.blocked_tree.heading("reason", text="Reason")







        self.blocked_tree.heading("timestamp", text="Time Blocked")







        







        # Define column widths







        self.blocked_tree.column("ip", width=150)







        self.blocked_tree.column("reason", width=250)







        self.blocked_tree.column("timestamp", width=150)







        







        # Add scrollbar







        scrollbar = ttk.Scrollbar(blocked_frame, orient=tk.VERTICAL, command=self.blocked_tree.yview)







        self.blocked_tree.configure(yscroll=scrollbar.set)







        







        # Pack the treeview and scrollbar







        self.blocked_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=0, pady=5)







        







        # Context menu







        self.blocked_context_menu = tk.Menu(self.blocked_tree, tearoff=0)







        self.blocked_context_menu.add_command(label="Unblock IP", command=self.unblock_selected_ip)







        self.blocked_context_menu.add_command(label="Copy IP", command=lambda: self.copy_to_clipboard(self.get_selected_blocked_ip()))







        







        self.blocked_tree.bind("<Button-3>", self.show_blocked_context_menu)







        







        # IP management controls (right side)







        control_frame = ttk.LabelFrame(right_panel, text="IP Controls")







        control_frame.pack(fill=tk.BOTH, padx=5, pady=5)







        







        # Block IP







        ttk.Label(control_frame, text="Block IP Address:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)







        self.block_ip_var = tk.StringVar()







        ttk.Entry(control_frame, textvariable=self.block_ip_var, width=20).grid(row=0, column=1, padx=5, pady=5)







        ttk.Button(control_frame, text="Block IP", command=self.block_ip_manual).grid(row=0, column=2, padx=5, pady=5)

        print("DEBUG: Block IP button created, bound to block_ip_manual")







        







        # Unblock IP







        ttk.Label(control_frame, text="Unblock IP Address:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)







        self.unblock_ip_var = tk.StringVar()







        ttk.Entry(control_frame, textvariable=self.unblock_ip_var, width=20).grid(row=1, column=1, padx=5, pady=5)







        ttk.Button(control_frame, text="Unblock IP", command=self.unblock_ip_manual).grid(row=1, column=2, padx=5, pady=5)







        







        # Bulk operations







        ttk.Button(control_frame, text="Unblock All IPs", command=self.unblock_all_ips).grid(row=2, column=0, columnspan=3, padx=5, pady=10)







        ttk.Button(control_frame, text="Export Blocked IPs", command=self.export_blocked_ips).grid(row=3, column=0, columnspan=3, padx=5, pady=5)







        ttk.Button(control_frame, text="Import Blocked IPs", command=self.import_blocked_ips).grid(row=4, column=0, columnspan=3, padx=5, pady=5)







    







    def create_logs_tab(self):







        """Create the logs tab with log viewer"""







        logs_frame = ttk.Frame(self.notebook)







        self.notebook.add(logs_frame, text="Logs")







        







        # Filter frame







        filter_frame = ttk.Frame(logs_frame)







        filter_frame.pack(fill=tk.X, padx=5, pady=5)







        







        ttk.Label(filter_frame, text="Log Level:").pack(side=tk.LEFT, padx=5)







        self.log_level_var = tk.StringVar(value="all")







        log_level_combo = ttk.Combobox(filter_frame, textvariable=self.log_level_var, 







                                     values=["all", "info", "warning", "error", "critical"])







        log_level_combo.pack(side=tk.LEFT, padx=5)







        log_level_combo.bind("<<ComboboxSelected>>", self.filter_logs)







        







        ttk.Label(filter_frame, text="Search:").pack(side=tk.LEFT, padx=5)







        self.log_search_var = tk.StringVar()







        ttk.Entry(filter_frame, textvariable=self.log_search_var, width=20).pack(side=tk.LEFT, padx=5)







        ttk.Button(filter_frame, text="Search", command=self.filter_logs).pack(side=tk.LEFT, padx=5)







        







        ttk.Button(filter_frame, text="Refresh", command=lambda: threading.Thread(target=self.refresh_logs, daemon=True).start()).pack(side=tk.RIGHT, padx=5)



        ttk.Button(filter_frame, text="Clear Logs", command=lambda: threading.Thread(target=self.clear_logs, daemon=True).start()).pack(side=tk.RIGHT, padx=5)

        ttk.Button(filter_frame, text="Clear Logs", command=self.clear_logs).pack(side=tk.RIGHT, padx=5)







        







        # Log viewer







        self.log_text = scrolledtext.ScrolledText(logs_frame, height=30, width=120, wrap=tk.WORD)







        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        self.log_text.config(state=tk.DISABLED)







        







        # Set tags for different log levels







        self.log_text.tag_config('INFO', foreground="black")







        self.log_text.tag_config('WARNING', foreground="orange")







        self.log_text.tag_config('ERROR', foreground="red")







        self.log_text.tag_config('CRITICAL', foreground="red", background="yellow")







        







        # Load initial logs







        self.refresh_logs()







    







    def create_graphs_tab(self):







        """Create the graphs tab with real-time statistics visualization"""







        if not MATPLOTLIB_AVAILABLE:







            # Create a simple message if matplotlib is not available







            graphs_frame = ttk.Frame(self.notebook)







            self.notebook.add(graphs_frame, text="Graphs")







            







            msg = ttk.Label(graphs_frame, text="Matplotlib is required for graphs. Install with: pip install matplotlib")







            msg.pack(padx=20, pady=20)







            return







            







        # Create the tab with matplotlib graphs







        graphs_frame = ttk.Frame(self.notebook)



        self.notebook.add(graphs_frame, text="Graphs")







        # Create a notebook for different graphs



        graphs_notebook = ttk.Notebook(graphs_frame)



        graphs_notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        # Packet rate graph



        packet_frame = ttk.Frame(graphs_notebook)



        graphs_notebook.add(packet_frame, text="Packet Rate")



        self.packet_figure = Figure(figsize=(10, 6), dpi=100)



        self.packet_plot = self.packet_figure.add_subplot(111)



        self.packet_plot.set_title('Packet Rate')



        self.packet_plot.set_xlabel('Time')



        self.packet_plot.set_ylabel('Packets/sec')



        self.packet_plot.grid(True)



        self.packet_canvas = FigureCanvasTkAgg(self.packet_figure, packet_frame)



        self.packet_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)







        def update_packet_graph(self, frame):



            # Improved: Show only the last 100 points, add markers, set axis limits, and show 'No data' when empty



            self.packet_plot.clear()



            self.packet_plot.set_title('Packet Rate')



            self.packet_plot.set_xlabel('Time')



            self.packet_plot.set_ylabel('Packets/sec')



            self.packet_plot.grid(True)







            plot_times = self.packet_times[-100:]



            plot_counts = self.packet_counts[-100:]







            if plot_times and plot_counts:



                self.packet_plot.plot(plot_times, plot_counts, color='blue', marker='o', linestyle='-')



                self.packet_plot.set_xlim(left=min(plot_times), right=max(plot_times))



                self.packet_plot.set_ylim(bottom=0)



            else:



                self.packet_plot.text(0.5, 0.5, "No data", ha='center', va='center', fontsize=16, transform=self.packet_plot.transAxes)



            self.packet_canvas.draw()







        # Alert rate graph



        alert_frame = ttk.Frame(graphs_notebook)



        graphs_notebook.add(alert_frame, text="Alert Rate")



        self.alert_figure = Figure(figsize=(10, 6), dpi=100)



        self.alert_plot = self.alert_figure.add_subplot(111)



        self.alert_plot.set_title('Alert Rate')



        self.alert_plot.set_xlabel('Time')



        self.alert_plot.set_ylabel('Alerts/min')



        self.alert_plot.grid(True)



        self.alert_canvas = FigureCanvasTkAgg(self.alert_figure, alert_frame)



        self.alert_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)







        # Protocol distribution pie chart



        protocol_frame = ttk.Frame(graphs_notebook)



        graphs_notebook.add(protocol_frame, text="Protocol Distribution")



        # Create protocol chart with higher DPI for better rendering

        self.protocol_figure = Figure(figsize=(8, 6), dpi=120)

        self.protocol_plot = self.protocol_figure.add_subplot(111)

        self.protocol_plot.set_title('Protocol Distribution')

        

        # Create canvas with better antialiasing

        self.protocol_canvas = FigureCanvasTkAgg(self.protocol_figure, protocol_frame)

        self.protocol_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        

        # Set canvas properties to improve rendering quality

        self.protocol_canvas.draw()







        # Initialize with empty data



        # Initialize protocol data with empty counts

        self.protocol_data = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'Other': 0}



        # Initial chart update

        # Properly initialize the protocol chart by calling our update method

        self.update_protocol_chart()



        # Set up animation for real-time updates







        







        # Set up animation for real-time updates







        self.anim1 = animation.FuncAnimation(self.packet_figure, self.update_packet_graph, interval=1000)

        self.anim2 = animation.FuncAnimation(self.alert_figure, self.update_alert_graph, interval=1000)

        # Add animation for protocol chart updates with optimized parameters

        # Create animation with settings specifically designed to prevent glitching

        self.anim3 = animation.FuncAnimation(

            self.protocol_figure,

            self.update_protocol_chart_animation,

            interval=2000,  # Less frequent updates to reduce flicker (every 2 seconds)

            blit=False,     # Must be False for pie charts to avoid artifacts

            cache_frame_data=False,  # Critical: prevents frame caching that causes ghosting

            repeat=True,    # Ensure continuous updates

            save_count=0    # Don't save any frames

        )





    

    

    def update_protocol_chart_animation(self, frame):

        """Animation callback for protocol chart updates"""

        # This is deliberately simplified - all complex drawing operations

        # are moved into update_protocol_chart to avoid animation interference

        

        # Call our update method to redraw the chart

        self.update_protocol_chart()

        

        # Return the plot for animation

        return self.protocol_plot,

        

    def update_protocol_chart(self):

        """Update the protocol distribution chart efficiently"""

        # Make sure we have the required attributes

        if not hasattr(self, 'protocol_plot') or not hasattr(self, 'protocol_canvas'):

            return

            

        # IMPORTANT: For complete clean-up, completely destroy and recreate the figure

        plt.close(self.protocol_figure)  # Close the figure properly to release resources

        self.protocol_figure = Figure(figsize=(8, 6), dpi=100)  # Create a fresh figure

        self.protocol_plot = self.protocol_figure.add_subplot(111)  # Add a fresh subplot

        

        # Reconnect the canvas to the new figure

        self.protocol_canvas.figure = self.protocol_figure

        

        # Get non-zero protocols for more efficient updating

        labels = []

        sizes = []

        colors = ['#ff9999', '#66b3ff', '#99ff99', '#ffcc99']  # Red, Blue, Green, Orange

        

        # Build data for the chart

        for protocol, count in self.protocol_data.items():

            if count > 0:

                labels.append(f"{protocol}\n({count})")

                sizes.append(count)

        

        # Handle empty data case

        if not sizes:

            self.protocol_plot.text(0.5, 0.5, "No data", ha='center', va='center', fontsize=16)

        else:

            # Create pie chart with improved styling

            patches, texts, autotexts = self.protocol_plot.pie(

                sizes, 

                labels=labels,

                colors=colors[:len(sizes)],

                autopct='%1.1f%%',

                shadow=True,

                startangle=90,

                wedgeprops={'alpha': 0.8, 'linewidth': 1, 'edgecolor': 'white'},

                textprops={'fontsize': 10},

                normalize=True,  # Ensure proper percentage calculation

                radius=0.8      # Slightly smaller radius to prevent edge cutting

            )

            

            # Enhance text visibility

            for autotext in autotexts:

                autotext.set_color('white')

                autotext.set_fontweight('bold')

            

            for text in texts:

                text.set_fontweight('bold')

        

        # Add a title with padding to prevent overlap

        self.protocol_plot.set_title('Protocol Distribution', fontweight='bold', pad=20)

        

        # Ensure perfect circular appearance

        self.protocol_plot.axis('equal')

        

        # Set explicit axis limits to prevent shifting

        self.protocol_plot.set_xlim(-1.2, 1.2)

        self.protocol_plot.set_ylim(-1.2, 1.2)

        

        # Use tight_layout to prevent element overlap

        self.protocol_figure.tight_layout(pad=1.2)

        

        # Force a complete redraw of the new figure

        self.protocol_canvas.draw()

        self.protocol_canvas.flush_events()

    

    def create_config_tab(self):







        """Create the configuration tab with system settings"""







        config_frame = ttk.Frame(self.notebook)







        self.notebook.add(config_frame, text="Configuration")



        # --- Performance mode toggle ---

        perf_frame = ttk.LabelFrame(config_frame, text="Performance Mode")

        perf_frame.pack(fill=tk.X, padx=5, pady=5)

        self.perf_mode_var = tk.BooleanVar(value=False)

        def apply_perf_mode():

            self.perf_mode = self.perf_mode_var.get()

        ttk.Checkbutton(perf_frame, text="Performance Mode (small cap, slower graph/UI, better for DoS)", variable=self.perf_mode_var, command=apply_perf_mode).pack(anchor=tk.W, padx=8)







        







        # Split into left and right panels







        left_panel = ttk.Frame(config_frame)







        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        right_panel = ttk.Frame(config_frame)







        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # System settings (left side)







        system_frame = ttk.LabelFrame(left_panel, text="System Settings")







        system_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)







        







        # Log settings







        ttk.Label(system_frame, text="Log Level:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)







        self.config_log_level = tk.StringVar(value="INFO")







        log_level_combo = ttk.Combobox(system_frame, textvariable=self.config_log_level, 







                                     values=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])







        log_level_combo.grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(system_frame, text="Log File:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)







        self.config_log_file = tk.StringVar(value="ids_ips.log")







        log_file_frame = ttk.Frame(system_frame)







        log_file_frame.grid(row=1, column=1, sticky=tk.W, padx=5, pady=5)







        ttk.Entry(log_file_frame, textvariable=self.config_log_file, width=20).pack(side=tk.LEFT)







        ttk.Button(log_file_frame, text="Browse", command=self.browse_log_file).pack(side=tk.LEFT, padx=5)







        







        # Notification settings







        ttk.Label(system_frame, text="Enable Desktop Notifications:").grid(row=2, column=0, sticky=tk.W, padx=5, pady=5)







        self.config_notifications = tk.BooleanVar(value=True)







        ttk.Checkbutton(system_frame, variable=self.config_notifications).grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)







        







        ttk.Label(system_frame, text="Only Notify for Severity:").grid(row=3, column=0, sticky=tk.W, padx=5, pady=5)







        self.config_notify_level = tk.StringVar(value="high")







        notify_level_combo = ttk.Combobox(system_frame, textvariable=self.config_notify_level, 







                                       values=["low", "medium", "high", "critical"])







        notify_level_combo.grid(row=3, column=1, sticky=tk.W, padx=5, pady=5)







        







        # Rule configuration (right side)

        rule_frame = ttk.LabelFrame(right_panel, text="Rule Configuration")

        rule_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        

        # Rule/threshold settings

        ttk.Label(rule_frame, text="Port Scan Detection Threshold:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)

        self.config_port_scan_threshold = tk.IntVar(value=10)

        ttk.Spinbox(rule_frame, from_=1, to=100, textvariable=self.config_port_scan_threshold, width=5).grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)



        ttk.Label(rule_frame, text="DoS Detection Threshold:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)

        self.config_dos_threshold = tk.IntVar(value=200)

        ttk.Spinbox(rule_frame, from_=10, to=1000, textvariable=self.config_dos_threshold, width=5).grid(row=1, column=1, sticky=tk.W, padx=5, pady=5)



        ttk.Label(rule_frame, text="Detection Timeframe (sec):").grid(row=2, column=0, sticky=tk.W, padx=5, pady=5)

        self.config_timeframe = tk.IntVar(value=60)

        ttk.Spinbox(rule_frame, from_=10, to=300, textvariable=self.config_timeframe, width=5).grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)



        # ---- Protocol filter section ----

        proto_frame = ttk.LabelFrame(rule_frame, text="Protocols Monitored")

        proto_frame.grid(row=3, column=0, columnspan=2, sticky=tk.W + tk.E, padx=5, pady=5)

        self.protocol_tcp = tk.BooleanVar(value=True)

        self.protocol_udp = tk.BooleanVar(value=True)

        self.protocol_icmp = tk.BooleanVar(value=True)

        self.protocol_ip = tk.BooleanVar(value=True)

        ttk.Checkbutton(proto_frame, text="TCP", variable=self.protocol_tcp).grid(row=0, column=0, sticky=tk.W, padx=2)

        ttk.Checkbutton(proto_frame, text="UDP", variable=self.protocol_udp).grid(row=0, column=1, sticky=tk.W, padx=2)

        ttk.Checkbutton(proto_frame, text="ICMP", variable=self.protocol_icmp).grid(row=0, column=2, sticky=tk.W, padx=2)

        ttk.Checkbutton(proto_frame, text="IP (Other)", variable=self.protocol_ip).grid(row=0, column=3, sticky=tk.W, padx=2)



        # ---- Advanced Notification Frame ----

        notif_frame = ttk.LabelFrame(left_panel, text="Advanced Notification")

        notif_frame.pack(fill=tk.BOTH, expand=False, padx=5, pady=5)



        ttk.Label(notif_frame, text="Email Alerts (SMTP):").grid(row=0, column=0, sticky=tk.W, padx=2, pady=2)

        self.email_enabled = tk.BooleanVar(value=False)

        ttk.Checkbutton(notif_frame, text="Enable Email", variable=self.email_enabled).grid(row=0, column=1, padx=2)



        ttk.Label(notif_frame, text="SMTP Server:").grid(row=1, column=0, sticky=tk.W, padx=2)

        self.smtp_server = tk.StringVar()

        ttk.Entry(notif_frame, textvariable=self.smtp_server, width=18).grid(row=1, column=1, padx=2)



        ttk.Label(notif_frame, text="Port:").grid(row=2, column=0, sticky=tk.W, padx=2)

        self.smtp_port = tk.IntVar(value=587)

        ttk.Entry(notif_frame, textvariable=self.smtp_port, width=7).grid(row=2, column=1, padx=2, sticky=tk.W)



        ttk.Label(notif_frame, text="Username:").grid(row=3, column=0, sticky=tk.W, padx=2)

        self.smtp_username = tk.StringVar()

        ttk.Entry(notif_frame, textvariable=self.smtp_username, width=18).grid(row=3, column=1, padx=2)



        ttk.Label(notif_frame, text="Password:").grid(row=4, column=0, sticky=tk.W, padx=2)

        self.smtp_password = tk.StringVar()

        ttk.Entry(notif_frame, textvariable=self.smtp_password, show="*", width=18).grid(row=4, column=1, padx=2)



        ttk.Label(notif_frame, text="To Email:").grid(row=5, column=0, sticky=tk.W, padx=2)

        self.smtp_to = tk.StringVar()

        ttk.Entry(notif_frame, textvariable=self.smtp_to, width=18).grid(row=5, column=1, padx=2)



        # Severity filter for email alerts

        ttk.Label(notif_frame, text="Notify only if severity is ≥").grid(row=6, column=0, sticky=tk.W, padx=2)

        self.email_min_severity = tk.StringVar(value="high")

        email_severity_combo = ttk.Combobox(notif_frame, textvariable=self.email_min_severity,

                                            values=["low", "medium", "high", "critical"], width=12)

        email_severity_combo.grid(row=6, column=1, padx=2, pady=2, sticky=tk.W)



        # Email cooldown window

        ttk.Label(notif_frame, text="Email Cooldown (min):").grid(row=7, column=0, sticky=tk.W, padx=2)

        self.email_cooldown = tk.IntVar(value=5)

        ttk.Spinbox(notif_frame, from_=1, to=60, textvariable=self.email_cooldown, width=6).grid(row=7, column=1, sticky=tk.W, padx=2)



        # Save/Load Advanced Notification buttons (row 8 & 9)

        ttk.Button(notif_frame, text="Save Advanced Notification", command=self.save_advanced_notification).grid(row=8, column=0, padx=2, pady=8, sticky=tk.EW)

        ttk.Button(notif_frame, text="Load Advanced Notification", command=self.load_advanced_notification).grid(row=9, column=0, columnspan=2, padx=2, pady=(0, 10), sticky=tk.EW)

        button_frame = ttk.Frame(config_frame)

        button_frame.pack(fill=tk.X, padx=5, pady=10)

        ttk.Button(button_frame, text="Save Configuration", command=self.save_configuration).pack(side=tk.RIGHT, padx=5)

        ttk.Button(button_frame, text="Reset to Defaults", command=self.reset_configuration).pack(side=tk.RIGHT, padx=5)











    # ----- Custom rule dialog handlers -----

    def add_rule_dialog(self):

        self._show_rule_dialog()



    def edit_rule_dialog(self):

        selection = self.rules_listbox.curselection()

        if not selection:

            return

        index = selection[0]

        rule = self.custom_rules[index]

        self._show_rule_dialog(edit=True, rule=rule, index=index)



    def delete_selected_rule(self):

        selection = self.rules_listbox.curselection()

        if not selection:

            return

        idx = selection[0]

        del self.custom_rules[idx]

        self.rules_listbox.delete(idx)



    def _show_rule_dialog(self, edit=False, rule=None, index=None):

        # Simple dialog to add/edit rule

        top = tk.Toplevel(self.root)

        top.title("Edit Rule" if edit else "Add Rule")

        tk.Label(top, text="Rule Type:").grid(row=0, column=0)

        rule_type = tk.StringVar(value=(rule["type"] if rule and "type" in rule else "Signature"))

        rule_type_combo = ttk.Combobox(top, textvariable=rule_type, values=["Signature", "IP", "PortScan", "DoS"])

        rule_type_combo.grid(row=0, column=1)



        tk.Label(top, text="Name:").grid(row=1, column=0)

        name_var = tk.StringVar(value=rule["name"] if rule else "")

        tk.Entry(top, textvariable=name_var).grid(row=1, column=1)



        tk.Label(top, text="Description:").grid(row=2, column=0)

        desc_var = tk.StringVar(value=rule["description"] if rule else "")

        tk.Entry(top, textvariable=desc_var).grid(row=2, column=1)



        tk.Label(top, text="Severity:").grid(row=3, column=0)

        severity_var = tk.StringVar(value=rule["severity"] if rule else "medium")

        ttk.Combobox(top, textvariable=severity_var, values=["low", "medium", "high", "critical"]).grid(row=3, column=1)

        

        # Signature Rule specific:

        tk.Label(top, text="Pattern (for Signature Only):").grid(row=4, column=0)

        pattern_var = tk.StringVar(value=rule.get("pattern","") if rule and rule["type"] == "Signature" else "")

        tk.Entry(top, textvariable=pattern_var).grid(row=4, column=1)



        # IP Rule specific:

        tk.Label(top, text="IP(s) (for IP rule) [comma separated]:").grid(row=5, column=0)

        ips_var = tk.StringVar(value=rule.get("ip_addresses","") if rule and rule["type"] == "IP" else "")

        tk.Entry(top, textvariable=ips_var).grid(row=5, column=1)



        # Threshold/timeframe configs:

        tk.Label(top, text="Threshold (PortScan/DoS):").grid(row=6, column=0)

        thresh_var = tk.IntVar(value=int(rule.get("threshold", 0)) if rule and rule["type"] in ("PortScan","DoS") else 0)

        tk.Entry(top, textvariable=thresh_var).grid(row=6, column=1)

        tk.Label(top, text="Timeframe (PortScan/DoS):").grid(row=7, column=0)

        frame_var = tk.IntVar(value=int(rule.get("timeframe", 60)) if rule and rule["type"] in ("PortScan","DoS") else 60)

        tk.Entry(top, textvariable=frame_var).grid(row=7, column=1)



        def save_rule():

            rtype = rule_type.get()

            r = {"type": rtype, "name": name_var.get(), "description": desc_var.get(), "severity": severity_var.get()}

            if rtype == "Signature":

                r["pattern"] = pattern_var.get()

            elif rtype == "IP":

                r["ip_addresses"] = [ip.strip() for ip in ips_var.get().split(",") if ip.strip()]

            elif rtype == "PortScan":

                r["threshold"] = thresh_var.get()

                r["timeframe"] = frame_var.get()

            elif rtype == "DoS":

                r["threshold"] = thresh_var.get()

                r["timeframe"] = frame_var.get()

            if edit:

                self.custom_rules[index] = r

                self.rules_listbox.delete(index)

                self.rules_listbox.insert(index, r["name"] + f" ({r['type']})")

            else:

                self.custom_rules.append(r)

                self.rules_listbox.insert(tk.END, r["name"] + f" ({r['type']})")

            top.destroy()



        ttk.Button(top, text="Save", command=save_rule).grid(row=8, column=1, sticky=tk.E, pady=6)

        ttk.Button(top, text="Cancel", command=top.destroy).grid(row=8, column=0, sticky=tk.W, pady=6)







    # --- GUI Performance Optimization ---

    def process_events(self):

        """Batch process events from the event queue with throttling to keep GUI responsive."""

        EVENT_BATCH_INTERVAL = 100 if not getattr(self, "perf_mode", False) else 200  # ms

        ALERT_CAP = 200 if not getattr(self, "perf_mode", False) else 50

        PACKET_CAP = 200 if not getattr(self, "perf_mode", False) else 50

        DEDUP_WINDOW = 10 if not getattr(self, "perf_mode", False) else 20  # seconds



        if not hasattr(self, "recent_alert_keys"):

            self.recent_alert_keys = {}  # {(src_ip, rule, severity): last_time_displayed}



        new_alerts = []

        new_packets = []



        now = time.time()

        try:

            while not self.event_queue.empty():

                event = self.event_queue.get_nowait()

                if event.event_type == IDSEvent.PACKET:

                    # Buffer packets; don't update GUI immediately.

                    new_packets.append(event)

                elif event.event_type == IDSEvent.ALERT:

                    # Deduplicate similar alerts in a rolling window.

                    alert_info = event.data

                    key = (alert_info.get("src_ip"), str(alert_info.get("rules")), alert_info.get("severity"))

                    last_time = self.recent_alert_keys.get(key, 0)

                    if now - last_time > DEDUP_WINDOW:

                        new_alerts.append(event)

                        self.recent_alert_keys[key] = now

                elif event.event_type == IDSEvent.STATUS:

                    self.handle_status_event(event)

                elif event.event_type == IDSEvent.LOG:

                    self.handle_log_event(event)

                elif event.event_type == IDSEvent.STATS:

                    self.handle_stats_event(event)

                # else: ignore



            # Prune old dedup entries

            expired = [k for k, t in self.recent_alert_keys.items() if now - t > DEDUP_WINDOW * 2]

            for k in expired:

                del self.recent_alert_keys[k]



            # Batch update alerts in GUI (preserve cap, drop oldest, don't add dupe)

            for event in new_alerts:

                self.handle_alert_event(event)

            if len(self.alerts) > ALERT_CAP:

                self.alerts = self.alerts[:ALERT_CAP]

                # Remove extra from tree

                for iid in self.alerts_tree.get_children()[ALERT_CAP:]:

                    self.alerts_tree.delete(iid)



            # Batch update packet display in GUI (preserve cap, drop oldest)

            for event in new_packets:

                self.handle_packet_event(event)

            if hasattr(self, 'packet_count') and self.packet_count > PACKET_CAP:

                to_del = self.packets_tree.get_children()[PACKET_CAP:]

                for iid in to_del:

                    self.packets_tree.delete(iid)

                self.packet_count = PACKET_CAP



            # Update uptime if system is running

            if self.running and hasattr(self, 'start_time'):

                uptime_seconds = int(time.time() - self.start_time)

                hours, remainder = divmod(uptime_seconds, 3600)

                minutes, seconds = divmod(remainder, 60)

                uptime_str = f"{hours:02d}:{minutes:02d}:{seconds:02d}"

                self.uptime_label.config(text=uptime_str)

        except Exception as e:

            logger.error(f"Error processing (batched) events: {str(e)}")



        # Set the next batch: throttle based on perf_mode setting

        self.root.after(EVENT_BATCH_INTERVAL, self.process_events)







    def handle_packet_event(self, event):







        """Handle packet events"""







        packet_info = event.data







        







        # Update packet display







        self.packet_count += 1







        







        # Add to packets tree view (at the top)







        info = f"Length: {packet_info['length']} bytes"







        item_id = self.packets_tree.insert("", 0, values=(







            packet_info["timestamp"],







            packet_info["protocol"],







            packet_info["src_ip"],







            packet_info["dst_ip"],







            packet_info["length"],







            info







        ))







        







        # Keep only the most recent 1000 packets in the view







        if self.packet_count > 1000:







            for old_item in self.packets_tree.get_children()[-1:]:







                self.packets_tree.delete(old_item)







        



        # Update recent packets text







        self.recent_packets_text.config(state=tk.NORMAL)







        self.recent_packets_text.insert(



            tk.END,



            f"{packet_info['timestamp']} - {packet_info['protocol']} - {packet_info['src_ip']} -> {packet_info['dst_ip']}\n"



        )







        # Keep only the most recent 1000 packets in the view



        if self.packet_count > 1000:



            for old_item in self.packets_tree.get_children()[:-1000]:



                self.packets_tree.delete(old_item)







        self.recent_packets_text.see(tk.END)



        self.recent_packets_text.config(state=tk.DISABLED)







        # Update protocol distribution data

        # Store previous protocol data for comparison

        old_protocol_data = dict(self.protocol_data)

        

        # Update protocol distribution data

        if packet_info["protocol"] == "TCP":

            self.protocol_data["TCP"] += 1

        elif packet_info["protocol"] == "UDP":

            self.protocol_data["UDP"] += 1

        elif packet_info["protocol"] == "ICMP":

            self.protocol_data["ICMP"] += 1

        else:

            self.protocol_data["Other"] += 1

            

        # Only trigger immediate update if the data actually changed

        # and only do this occasionally to avoid too frequent updates

        if old_protocol_data != self.protocol_data:

            # Every 10 packet updates, force an immediate chart update

            # for more responsive feedback while still keeping animation smooth

            if self.packet_count % 10 == 0:

                self.update_protocol_chart()

            pass







    







    # Email rate-limiting: alert_type -> last_sent_time

    EMAIL_ALERT_CACHE = {}



    def handle_alert_event(self, event):

        """Handle alert events"""

        print("===============================================")

        print(f"[ALERT] GUI RECEIVED ALERT: {event.data}")

        print("===============================================")

        

        # Extract alert info from the event

        alert_info = event.data

        

        # Update alert count and list

        self.alert_count += 1

        self.alerts.append(alert_info)

        print(f"[ALERT] Alert #{self.alert_count} added to internal list")

        

        # Log the alert with severity level

        severity = alert_info.get("severity", "medium")

        src_ip = alert_info.get("src_ip", "Unknown")

        rules = alert_info.get("rules", ["Unknown"])

        if isinstance(rules, list):

            rule_name = ", ".join(rules)

        else:

            rule_name = str(rules)

        

        log_msg = f"Alert detected: {rule_name} from {src_ip} (Severity: {severity})"

        if severity == "critical":

            logger.critical(log_msg)

        elif severity == "high":

            logger.error(log_msg)

        elif severity == "medium":

            logger.warning(log_msg)

        else:

            logger.info(log_msg)

        

        # Extract data with safe defaults

        timestamp = alert_info.get("timestamp", datetime.now().strftime("%H:%M:%S.%f")[:-3])

        severity = alert_info.get("severity", "medium")

        

        # Handle rules field (could be a list or a string)

        rules = alert_info.get("rules", ["Unknown"])

        if isinstance(rules, list):

            rule_name = ", ".join(rules)

        else:

            rule_name = str(rules)

            

        description = alert_info.get("description", "No description available")

        src_ip = alert_info.get("src_ip", "Unknown")

        dst_ip = alert_info.get("dst_ip", "Unknown")

        

        print(f"[ALERT] Processing: {severity} alert - {rule_name} from {src_ip}")

        

        # Update alert count label in dashboard

        try:

            self.alerts_label.config(text=str(self.alert_count))

            print(f"[ALERT] Updated dashboard alert count to {self.alert_count}")

        except Exception as e:

            print(f"[ERROR] Failed to update alert count label: {str(e)}")

        

        # Insert into alerts treeview

        try:

            values = (timestamp, severity, rule_name, description, src_ip, dst_ip)

            item_id = self.alerts_tree.insert("", 0, values=values)

            print(f"[ALERT] Added alert to treeview with ID: {item_id}")

            

            # Force update

            self.alerts_tree.update()

            self.alerts_tree.see(item_id)

        except Exception as e:

            print(f"[ERROR] Failed to add alert to treeview: {str(e)}")

            import traceback

            print(traceback.format_exc())

        

        # Update recent alerts text widget

        try:

            # Format the alert text

            alert_text = f"[{severity.upper()}] {timestamp} - {rule_name}: {description} from {src_ip}\n"

            

            # Update the text widget

            self.recent_alerts_text.config(state=tk.NORMAL)

            self.recent_alerts_text.insert(tk.END, alert_text)

            

            # Limit the text to the most recent 50 alerts

            num_lines = int(self.recent_alerts_text.index('end-1c').split('.')[0])

            if num_lines > 50:

                self.recent_alerts_text.delete('1.0', '2.0')

            

            # Scroll to show the latest alert

            self.recent_alerts_text.see(tk.END)

            self.recent_alerts_text.config(state=tk.DISABLED)

            print(f"[ALERT] Updated recent alerts text display")

            

            # Force update

            self.recent_alerts_text.update()

        except Exception as e:

            print(f"[ERROR] Failed to update recent alerts text: {str(e)}")

            import traceback

            print(traceback.format_exc())

        

        # If this alert resulted in a blocked IP, update the blocked IPs display

        if alert_info.get("blocked", False):

            try:

                self.blocked_ips.add(src_ip)

                self.update_blocked_ips_display()

                self.blocked_label.config(text=str(len(self.blocked_ips)))

                print(f"[ALERT] Added {src_ip} to blocked IPs list")

            except Exception as e:

                print(f"[ERROR] Failed to update blocked IPs: {str(e)}")

        

        # Show desktop notification for high severity alerts if enabled

        try:

            # Desktop notification

            if severity in ["high", "critical"] and hasattr(self, 'config_notifications') and self.config_notifications.get():

                self.show_notification(f"Security Alert: {rule_name}", description)

                print(f"[ALERT] Showed notification for high severity alert")



            # EMAIL rate limiting and sending

            if getattr(self, "email_enabled", None) and getattr(self, "email_enabled").get():

                # Compose cooldown key and get current time

                alert_key = (src_ip, rule_name, severity)

                now = time.time()

                cooldown_min = self.email_cooldown.get() if hasattr(self, "email_cooldown") else 5

                cooldown_sec = cooldown_min * 60



                # Clean expired keys (optional, keeps dict small)

                keys_to_del = [k for k, t in self.EMAIL_ALERT_CACHE.items() if now - t > 24*3600]

                for k in keys_to_del:

                    del self.EMAIL_ALERT_CACHE[k]



                # Default: only one email per cooldown on this alert class

                last_sent = self.EMAIL_ALERT_CACHE.get(alert_key, 0)

                if now - last_sent > cooldown_sec:

                    # Send email

                    self._send_email_alert(subject=f"IDS/IPS Alert: {severity.upper()} - {rule_name}",

                                          message=f"{timestamp} {severity.upper()} - {rule_name}\n\n"

                                                  f"Description: {description}\n"

                                                  f"Source IP: {src_ip}\n"

                                                  f"Destination IP: {dst_ip}\n")

                    self.EMAIL_ALERT_CACHE[alert_key] = now

                else:

                    print(f"[EMAIL] Email alert suppressed for {alert_key} (within cooldown window)")

        except Exception as e:

            print(f"[ERROR] Failed to show notification/send email: {str(e)}")

        

        # No longer automatically switching to alerts tab

        # Automatic tab switching removed to prevent GUI focus changes

        print(f"[ALERT] Alert recorded (tab switching disabled)")

        

        print("[ALERT] Alert processing completed")

        print("===============================================")







    def show_notification(self, title, message):



        """Show a desktop notification (fallback: Tkinter messagebox), only once per session."""



        if not hasattr(self, '_notification_shown'):



            self._notification_shown = False



        if self._notification_shown:



            return



        self._notification_shown = True



        try:



            from tkinter import messagebox



            messagebox.showinfo(title, message)



        except Exception:



            print(f"[NOTIFICATION] {title}: {message}")







    



    def _send_email_alert(self, subject, message):

        """Send an email alert with current SMTP GUI config if enabled."""

        import smtplib

        from email.mime.text import MIMEText



        # Gather email config

        smtp_server = self.smtp_server.get() if hasattr(self, "smtp_server") else ""

        smtp_port = int(self.smtp_port.get()) if hasattr(self, "smtp_port") else 587

        smtp_user = self.smtp_username.get() if hasattr(self, "smtp_username") else ""

        smtp_pass = self.smtp_password.get() if hasattr(self, "smtp_password") else ""

        smtp_to = self.smtp_to.get() if hasattr(self, "smtp_to") else ""

        if not smtp_server or not smtp_to:

            logger.warning("Cannot send email alert: missing SMTP server or recipient email.")

            return



        # Compose MIME email

        msg = MIMEText(message)

        msg['Subject'] = subject

        msg['From'] = smtp_user or smtp_to

        msg['To'] = smtp_to



        try:

            with smtplib.SMTP(smtp_server, smtp_port, timeout=10) as server:

                server.ehlo()

                if smtp_port == 587 or smtp_port == 25:

                    server.starttls()

                if smtp_user:

                    server.login(smtp_user, smtp_pass)

                server.sendmail(msg['From'], [smtp_to], msg.as_string())

            logger.info(f"Email alert sent: {subject} to {smtp_to}")

        except Exception as e:

            logger.error(f"Failed to send email alert: {e}")



    def handle_status_event(self, event):







        """Handle status change events"""







        status_info = event.data







        







        if "status" in status_info:







            status = status_info["status"]







            if status == "running":







                self.status_label.config(text="Running", foreground="green")







            elif status == "stopped":







                self.status_label.config(text="Stopped", foreground="red")







            else:







                self.status_label.config(text=status)







    







    def handle_log_event(self, event):







        """Handle log events"""







        log_info = event.data







        







        # Add to log text with appropriate formatting







        level = log_info.get("level", "INFO")







        message = log_info.get("message", "")







        timestamp = log_info.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))







        







        log_entry = f"{timestamp} - {level} - {message}\n"







        







        self.log_text.config(state=tk.NORMAL)







        self.log_text.insert(tk.END, log_entry, level)







        self.log_text.see(tk.END)







        self.log_text.config(state=tk.DISABLED)







    







    def handle_stats_event(self, event):







        """Handle statistics update events"""







        stats = event.data







        







        # Update labels







        self.packets_label.config(text=str(stats.get("packets_processed", 0)))







        self.alerts_label.config(text=str(stats.get("alerts_triggered", 0)))







        self.blocked_label.config(text=str(stats.get("packets_blocked", 0)))







        





        

        # Update protocol data if available

        if "protocols" in stats:

            # Store previous protocol data for comparison

            old_protocol_data = dict(self.protocol_data)

            

            # Update with new protocol data

            self.protocol_data = dict(stats["protocols"])

            

            # Force update if there was a significant change in the data

            # (more than 10% change in any protocol count)

            significant_change = False

            for protocol in self.protocol_data:

                old_count = old_protocol_data.get(protocol, 0)

                new_count = self.protocol_data.get(protocol, 0)

                if old_count > 0 and abs(new_count - old_count) / old_count > 0.1:

                    significant_change = True

                    break

                    

            if significant_change:

                self.update_protocol_chart()

        

        # Update graph data







        current_time = time.strftime("%H:%M:%S")







        self.packet_times.append(current_time)







        self.packet_counts.append(stats.get("packets_processed", 0))







        self.alert_counts.append(stats.get("alerts_triggered", 0))







        







        # Keep only the most recent data points







        if len(self.packet_times) > 60:  # Keep 1 minute of data with 1-second intervals







            self.packet_times.pop(0)







            self.packet_counts.pop(0)







            self.alert_counts.pop(0)







    







    def toggle_system(self):

        """Start or stop the IDS/IPS system"""

        if not self.running:

            # Log more details about the start operation

            interface = self.interface_var.get()

            mode = self.mode_var.get()

            logger.info(f"User initiated system start - Interface: {interface}, Mode: {mode}")

            self.start_system()

        else:

            # Log uptime when stopping

            if hasattr(self, 'start_time'):

                uptime = time.time() - self.start_time

                uptime_str = f"{int(uptime // 3600)}h {int((uptime % 3600) // 60)}m {int(uptime % 60)}s"

                logger.info(f"User initiated system stop - System uptime: {uptime_str}")

            else:

                logger.info("User initiated system stop")

            self.stop_system()







    







    def start_system(self):







        """Start the IDS/IPS system"""







        if not IDS_IPS_IMPORTED:







            messagebox.showerror("Error", "Could not import the IDS/IPS system. Make sure python_ids_ips.py is available.")







            return







            







        interface = self.interface_var.get()







        mode = self.mode_var.get()







        







        if not interface:







            messagebox.showerror("Error", "No network interface selected.")







            return







        







        # Check if running as admin/root (required for packet capture)

        import os, sys

        def is_admin():

            if os.name == 'nt':

                try:

                    import ctypes

                    return ctypes.windll.shell32.IsUserAnAdmin() != 0

                except Exception:

                    return False

            else:

                return hasattr(os, 'geteuid') and os.geteuid() == 0

        if not is_admin():

            messagebox.showerror("Error", "This application requires administrator/root privileges to capture packets.\nPlease run as Administrator (Windows) or with sudo/root (Linux).")

            return







            







        try:







            # Create IDS system instance







            self.ids_system = CustomIDSSystem(interface, mode, self.event_queue)

            print(f"[DEBUG] Instantiated IDS system: {type(self.ids_system)}")







            







            # Start in a separate thread







            self.system_thread = threading.Thread(target=self.run_ids_system)







            self.system_thread.daemon = True







            self.system_thread.start()







            







            # Update status







            self.running = True







            self.start_time = time.time()







            self.start_button.config(text="Stop System")







            self.status_label.config(text="Running", foreground="green")







            self.mode_label.config(text=mode.upper())







            self.interface_label.config(text=interface)







            







            # Send status event







            self.event_queue.put(IDSEvent(IDSEvent.STATUS, {"status": "running"}))







            



            # Log detailed system start information

            log_dir = os.path.dirname(os.path.abspath(__file__))

            log_file = os.path.join(log_dir, 'gui_ids_ips.log')

            logger.info(f"Started IDS/IPS system in {mode.upper()} mode on interface {interface}")

            logger.debug(f"System configuration: interface={interface}, mode={mode}, log_file={log_file}")

            

            # Force flush logs to ensure they're written to disk

            for handler in logger.handlers:

                if hasattr(handler, 'flush'):

                    handler.flush()

                    

        except Exception as e:

            import traceback

            error_details = traceback.format_exc()

            messagebox.showerror("Error", f"Failed to start IDS/IPS system: {str(e)}")

            logger.error(f"Failed to start IDS/IPS system: {str(e)}")

            logger.debug(f"Error details: {error_details}")







    







    def stop_system(self):







        """Stop the IDS/IPS system"""







        if not self.running or not self.ids_system:







            return







            







        try:







            # Stop the IDS system







            self.ids_system.stop()







            self.running = False







            







            # Update UI







            self.start_button.config(text="Start System")







            self.status_label.config(text="Stopped", foreground="red")







            







            # Send status event







            self.event_queue.put(IDSEvent(IDSEvent.STATUS, {"status": "stopped"}))







            







            logger.info("Stopped IDS/IPS system")







        except Exception as e:







            messagebox.showerror("Error", f"Error stopping IDS/IPS system: {str(e)}")







            logger.error(f"Error stopping IDS/IPS system: {str(e)}")







    







    def run_ids_system(self):







        """Run the IDS system in a separate thread"""







        try:







            self.ids_system.start()







        except Exception as e:







            logger.error(f"Error in IDS system thread: {str(e)}")







            self.event_queue.put(IDSEvent(IDSEvent.STATUS, {"status": "error"}))







    







    # ===== Data Management Methods =====







    def filter_alerts(self, event=None):







        """Filter alerts based on severity"""







        severity = self.severity_var.get()







        







        # Clear current display







        for item in self.alerts_tree.get_children():







            self.alerts_tree.delete(item)







        







        # Add filtered alerts







        for alert in self.alerts:







            if severity == "all" or alert.get("severity", "").lower() == severity.lower():







                self.alerts_tree.insert("", "end", values=(







                    alert.get("timestamp", ""),







                    alert.get("severity", ""),







                    alert.get("rule_name", ""),







                    alert.get("description", ""),







                    alert.get("src_ip", ""),







                    alert.get("dst_ip", "")







                ))







    







    def clear_alerts(self):







        """Clear all alerts"""







        if messagebox.askyesno("Confirm", "Are you sure you want to clear all alerts?"):







            self.alerts = []







            for item in self.alerts_tree.get_children():







                self.alerts_tree.delete(item)







            







            # Clear recent alerts text







            self.recent_alerts_text.config(state=tk.NORMAL)







            self.recent_alerts_text.delete(1.0, tk.END)







            self.recent_alerts_text.config(state=tk.DISABLED)







    







    def filter_packets(self, event=None):







        """Filter packets based on protocol and IP"""







        protocol = self.protocol_var.get()







        ip_filter = self.ip_filter_var.get()







        







        # Clear current display







        for item in self.packets_tree.get_children():







            self.packets_tree.delete(item)







            







        # Add filtered packets from buffer







        if hasattr(self, 'ids_system') and self.ids_system:







            for packet_info in self.ids_system.packet_buffer:







                # Apply protocol filter







                if protocol != "all" and packet_info["protocol"] != protocol:







                    continue







                    







                # Apply IP filter







                if ip_filter and ip_filter not in packet_info["src_ip"] and ip_filter not in packet_info["dst_ip"]:







                    continue







                    







                # Add to display







                info = f"Length: {packet_info['length']} bytes"







                self.packets_tree.insert("", "end", values=(







                    packet_info["timestamp"],







                    packet_info["protocol"],







                    packet_info["src_ip"],







                    packet_info["dst_ip"],







                    packet_info["length"],







                    info







                ))







    







    def clear_packet_filters(self):







        """Clear packet filters and show all packets"""







        self.protocol_var.set("all")







        self.ip_filter_var.set("")







        self.filter_packets()







    







    def filter_logs(self, event=None):







        """Filter logs based on level and search text"""







        level = self.log_level_var.get().upper()







        search = self.log_search_var.get()







        







        self.log_text.config(state=tk.NORMAL)







        self.log_text.delete(1.0, tk.END)







        







        try:

            # Read log file

            if os.path.exists('gui_ids_ips.log'):

                # Force flush any pending log records to make sure file is up to date

                for handler in logger.handlers:

                    if hasattr(handler, 'flush'):

                        handler.flush()

                

                try:

                    # Get absolute path to log file

                    log_dir = os.path.dirname(os.path.abspath(__file__))

                    log_file = os.path.join(log_dir, 'gui_ids_ips.log')

                    logger.debug(f"Reading log file from: {log_file}")

                    

                    # Attempt to open the log file with error handling

                    print(f"Reading log file: {log_file}")

                    with open(log_file, 'r') as f:

                        log_lines = f.readlines()

                    

                    num_lines = len(log_lines)

                    print(f"Read {num_lines} lines from log file")

                    logger.debug(f"Read {num_lines} lines from log file")

                    

                    # Add message to GUI if no logs found

                    if num_lines == 0:

                        self.log_text.insert(tk.END, "Log file exists but contains no entries.\n", "WARNING")

                        # Try to add a test entry

                        logger.warning("Empty log file detected during filter_logs operation")

                        with open(log_file, 'a') as f:

                            f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]} - WARNING - Empty log file detected during filter_logs operation\n")

                        

                        # Try reading again

                        with open(log_file, 'r') as f:

                            log_lines = f.readlines()

                        print(f"Re-read log file, now contains {len(log_lines)} lines")

                    

                    # Reverse the lines so newest are at the top

                    log_lines.reverse()

                    

                    # Process lines

                    for line in log_lines:

                        # Apply level filter

                        if level != "ALL" and level not in line:

                            continue







                            







                        # Apply search filter







                        if search and search.lower() not in line.lower():







                            continue







                            







                        # Determine log level for coloring







                        if "CRITICAL" in line:







                            tag = "CRITICAL"







                        elif "ERROR" in line:







                            tag = "ERROR"







                        elif "WARNING" in line:







                            tag = "WARNING"







                        else:







                            tag = "INFO"







                            

                        self.log_text.insert(tk.END, line, tag)

                

                except IOError as e:

                    error_msg = f"Cannot read log file: {str(e)}"

                    logger.error(error_msg)

                    self.log_text.insert(tk.END, f"{error_msg}\n", "ERROR")

            else:

                log_dir = os.path.dirname(os.path.abspath(__file__))

                log_file = os.path.join(log_dir, 'gui_ids_ips.log')

                error_msg = f"Log file doesn't exist yet at {log_file}. Actions will be logged here as they occur."

                logger.warning(error_msg)

                self.log_text.insert(tk.END, f"{error_msg}\n", "WARNING")

                

                # Create an empty log file to prevent future errors

                try:

                    with open(log_file, 'a') as f:

                        f.write("")

                    logger.info(f"Created new log file at {log_file}")

                except Exception as file_create_error:

                    error_msg = f"Cannot create log file: {str(file_create_error)}"

                    logger.error(error_msg)

                    self.log_text.insert(tk.END, f"{error_msg}\n", "ERROR")

                

        except Exception as e:

            error_msg = f"Error processing logs: {str(e)}"

            logger.error(error_msg)

            self.log_text.insert(tk.END, f"{error_msg}\n", "ERROR")

            

        # Show most recent logs at the top

        self.log_text.see("1.0")

        self.log_text.config(state=tk.DISABLED)







    







    def refresh_logs(self):

        """Refresh the log display with log file contents"""

        # Reset filters to show all logs

        self.log_level_var.set("all")

        self.log_search_var.set("")

        

        print("=== REFRESHING LOGS ===")

        

        # Get absolute log file path

        log_dir = os.path.dirname(os.path.abspath(__file__))

        log_file = os.path.join(log_dir, 'gui_ids_ips.log')

        

        # Write a log message to indicate refresh with unique timestamp

        refresh_timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

        refresh_message = f"Log display refreshed at {refresh_timestamp}"

        print(f"Logging refresh message: {refresh_message}")

        logger.info(refresh_message)

        

        # Force flush of all log handlers

        print("Flushing all log handlers...")

        for handler in logger.handlers:

            if hasattr(handler, 'flush'):

                try:

                    handler.flush()

                    print(f"Flushed handler: {handler}")

                    if hasattr(handler, 'stream') and hasattr(handler.stream, 'fileno'):

                        try:

                            os.fsync(handler.stream.fileno())

                            print(f"Forced fsync on handler stream")

                        except (OSError, AttributeError) as fsync_e:

                            print(f"Could not fsync: {fsync_e}")

                except Exception as e:

                    print(f"Error flushing handler: {e}")

                    

        # Also write directly to the log file as a backup

        try:

            with open(log_file, 'a') as f:

                direct_msg = f"{refresh_timestamp} - DIRECT - Log refreshed (direct write)\n"

                f.write(direct_msg)

                f.flush()

                try:

                    os.fsync(f.fileno())

                except OSError:

                    pass

                print(f"Direct write to log file: {direct_msg.strip()}")

        except Exception as direct_e:

            print(f"Error writing directly to log file: {direct_e}")

        

        # Clear the log text widget

        self.log_text.config(state=tk.NORMAL)

        self.log_text.delete(1.0, tk.END)

        

        # Add a header to the log display

        header = f"=== Log display refreshed at {refresh_timestamp} ===\n"

        self.log_text.insert(tk.END, header, "INFO")

        

        # Check if log file exists

        if not os.path.exists(log_file):

            error_msg = f"Log file not found at: {log_file}"

            self.log_text.insert(tk.END, f"{error_msg}\n", "ERROR")

            print(error_msg)

            

            # Create a new log file with test messages

            try:

                with open(log_file, 'w') as f:

                    f.write(f"{refresh_timestamp} - INFO - New log file created\n")

                    f.write(f"{refresh_timestamp} - WARNING - Test warning message\n")

                    f.write(f"{refresh_timestamp} - ERROR - Test error message\n")

                self.log_text.insert(tk.END, "Created new log file with test messages\n", "INFO")

                print(f"Created new log file at: {log_file}")

            except Exception as e:

                self.log_text.insert(tk.END, f"Failed to create log file: {e}\n", "ERROR")

                print(f"Failed to create log file: {e}")

            return

        

        # Check file size

        try:

            file_size = os.path.getsize(log_file)

            if file_size == 0:

                self.log_text.insert(tk.END, "Log file exists but is empty\n", "WARNING")

                print("Log file exists but is empty")

                

                # Add content to empty log file

                with open(log_file, 'w') as f:

                    f.write(f"{refresh_timestamp} - WARNING - Empty log file detected\n")

                    f.write(f"{refresh_timestamp} - INFO - Added content during refresh\n")

                self.log_text.insert(tk.END, "Added initial content to empty log file\n", "INFO")

                print("Added initial content to empty log file")

                return

        except Exception as e:

            self.log_text.insert(tk.END, f"Error checking log file: {e}\n", "ERROR")

            print(f"Error checking log file: {e}")

            return

        

        # Read and display log file contents

        try:

            print(f"Reading log file: {log_file}")

            with open(log_file, 'r') as f:

                log_lines = f.readlines()

            

            print(f"Read {len(log_lines)} lines from log file")

            

            # Check if we got any lines

            if not log_lines:

                self.log_text.insert(tk.END, "Log file exists but is empty\n", "WARNING")

                print("Log file is empty (no lines read)")

                

                # Try to write something to the log file

                try:

                    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                    with open(log_file, 'w') as f:

                        f.write(f"{timestamp} - WARNING - Empty log file detected during refresh\n")

                        f.write(f"{timestamp} - INFO - Writing test content to log file\n")

                        f.flush()

                    

                    # Try reading again

                    with open(log_file, 'r') as f:

                        log_lines = f.readlines()

                    print(f"Re-read log file, now contains {len(log_lines)} lines")

                    

                    if not log_lines:

                        print("WARNING: Log file still empty after write attempt!")

                        return

                except Exception as write_e:

                    print(f"Error writing to empty log file: {write_e}")

                    return

                

            # Process each line with filter

            level_filter = self.log_level_var.get().upper()

            search_text = self.log_search_var.get().lower()

            display_count = 0

            

            # Reverse the lines to show newest first

            log_lines.reverse()

            

            for line in log_lines:

                # Skip empty lines

                if not line.strip():

                    continue

                    

                # Apply level filter if set

                if level_filter != "ALL":

                    if level_filter not in line.upper():

                        continue

                

                # Apply search filter if set

                if search_text and search_text not in line.lower():

                    continue

                

                # Determine tag based on log level

                if "CRITICAL" in line.upper():

                    tag = "CRITICAL"

                elif "ERROR" in line.upper():

                    tag = "ERROR"

                elif "WARNING" in line.upper():

                    tag = "WARNING"

                else:

                    tag = "INFO"

                

                # Add the line to the text widget

                self.log_text.insert(tk.END, line, tag)

                

                # Add newline if not present

                if not line.endswith('\n'):

                    self.log_text.insert(tk.END, '\n')

                    

                display_count += 1

            

            # Show message if no lines matched filters

            if display_count == 0:

                self.log_text.insert(tk.END, "No log entries match the current filters\n", "WARNING")

            else:

                self.log_text.insert(tk.END, f"Displaying {display_count} log entries\n", "INFO")

            

            print(f"Displayed {display_count} log entries")

            

        except Exception as e:

            error_msg = f"Error reading log file: {e}"

            self.log_text.insert(tk.END, f"{error_msg}\n", "ERROR")

            print(error_msg)

        

        # Make the text widget read-only and scroll to top

        self.log_text.config(state=tk.DISABLED)

        self.log_text.see("1.0")

        

        # Force UI update

        self.log_text.update()

        self.root.update_idletasks()

        print("=== LOG REFRESH COMPLETE ===")

        

        # Also write directly to the log file as a fallback

        try:

            with open(log_file, 'a', buffering=0) as f:

                direct_msg = f"DIRECT WRITE: Log refreshed at {refresh_timestamp}\n"

                f.write(direct_msg)

                f.flush()

                os.fsync(f.fileno())

                print(f"Direct write to log file successful")

        except Exception as e:

            print(f"Error in direct write to log file: {str(e)}")

        

        # Explicitly flush all handlers to ensure messages are written to disk

        for handler in logger.handlers:

            if hasattr(handler, 'flush'):

                try:

                    handler.flush()

                    if hasattr(handler, 'stream') and hasattr(handler.stream, 'fileno'):

                        os.fsync(handler.stream.fileno())

                        print(f"Flushed and fsynced handler: {handler}")

                except (AttributeError, OSError) as e:

                    print(f"Error flushing handler: {str(e)}")

        

        # Check if log file exists and is readable

        if os.path.exists(log_file):

            try:

                # Check file size

                file_size = os.path.getsize(log_file)

                print(f"Log file exists with size: {file_size} bytes")

                logger.debug(f"Log file exists with size: {file_size} bytes")

                

                if file_size == 0:

                    # Log file exists but is empty - write a test message

                    with open(log_file, 'w') as f:

                        test_message = f"Log file initialized during refresh at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"

                        f.write(test_message)

                        f.flush()

                        os.fsync(f.fileno())

                    logger.warning("Created new log content as file was empty")

                    print("Created new log content as file was empty")

                

                # Check if file is readable

                with open(log_file, 'r') as f:

                    content = f.read()  # Read all content

                    content_size = len(content)

                print(f"Log file content size: {content_size} bytes")

                if content_size > 0:

                    print(f"Log file content preview: {content[:200]}...")

                    logger.debug(f"Log file is readable and has {content_size} bytes of content")

                else:

                    print("Log file exists but is empty - writing emergency content")

                    # Emergency direct write if file is empty

                    with open(log_file, 'w', buffering=0) as f:

                        emergency_msg = f"EMERGENCY CONTENT: File was empty during refresh at {datetime.now()}\n"

                        f.write(emergency_msg)

                        f.write("INFO - Emergency log message\n")

                        f.write("WARNING - This is a test warning\n")

                        f.write("ERROR - This is a test error\n")

                        f.flush()

                        os.fsync(f.fileno())

                    print("Emergency content written to log file")

            except Exception as e:

                error_msg = f"Error checking log file: {str(e)}"

                print(error_msg)

                logger.error(error_msg)

        else:

            warning_msg = f"Log file does not exist: {log_file}"

            print(warning_msg)

            logger.warning(warning_msg)

            

            # Create the log file with some initial content

            try:

                with open(log_file, 'w', buffering=0) as f:

                    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                    f.write(f"Log file created during refresh at {timestamp}\n")

                    f.write(f"INFO - {timestamp} - Log file created during GUI refresh\n")

                    f.write(f"WARNING - {timestamp} - This is a test warning message\n")

                    f.write(f"ERROR - {timestamp} - This is a test error message\n")

                    f.flush()

                    os.fsync(f.fileno())

                logger.info(f"Created new log file at {log_file}")

                print(f"Created new log file at {log_file} with initial content")

            except Exception as create_e:

                print(f"Failed to create log file: {str(create_e)}")

        

        # Clear and update the log text display

        print("Updating log text display")

        self.log_text.config(state=tk.NORMAL)

        self.log_text.delete(1.0, tk.END)

        

        # Insert a message to let the user know we're refreshing

        self.log_text.insert(tk.END, f"Log display refreshed at {refresh_timestamp}\n", "INFO")

        

        # Clear and prepare the log text display

        self.log_text.config(state=tk.NORMAL)

        self.log_text.delete(1.0, tk.END)

        

        # Add a header status message

        header_msg = f"Log display refreshed at {datetime.now().strftime('%H:%M:%S')}\n"

        self.log_text.insert(tk.END, header_msg, "INFO")

        

        # Read the log file directly to display in the GUI

        try:

            if os.path.exists(log_file) and os.path.getsize(log_file) > 0:

                with open(log_file, 'r') as f:

                    log_content = f.read()

                    

                print(f"Read {len(log_content)} bytes from log file")

                

                if log_content:

                    # Process each line

                    lines = log_content.split('\n')

                    print(f"Found {len(lines)} lines in log file")

                    

                    # Filter and color based on log level

                    filtered_count = 0

                    level_filter = self.log_level_var.get().upper()

                    search_filter = self.log_search_var.get().lower()

                    

                    # Show newest entries first

                    for line in reversed(lines):

                        if not line.strip():

                            continue  # Skip empty lines

                        

                        # Apply filters if set

                        if level_filter != "ALL" and level_filter not in line.upper():

                            continue

                            

                        if search_filter and search_filter not in line.lower():

                            continue

                            

                        filtered_count += 1

                            

                        # Determine log level for coloring

                        if "CRITICAL" in line:

                            self.log_text.insert(tk.END, line + "\n", "CRITICAL")

                        elif "ERROR" in line:

                            self.log_text.insert(tk.END, line + "\n", "ERROR")

                        elif "WARNING" in line:

                            self.log_text.insert(tk.END, line + "\n", "WARNING") 

                        else:

                            self.log_text.insert(tk.END, line + "\n", "INFO")

                    

                    print(f"Displayed {filtered_count} log lines after filtering")

                    

                    # Show a message if all lines were filtered out

                    if filtered_count == 0:

                        self.log_text.insert(tk.END, "No log entries match the current filters\n", "WARNING")

                else:

                    self.log_text.insert(tk.END, "Log file exists but contains no entries\n", "WARNING")

            else:

                self.log_text.insert(tk.END, "Log file does not exist or is empty\n", "WARNING")

                

                # Create log file with test content if it doesn't exist

                if not os.path.exists(log_file):

                    try:

                        with open(log_file, 'w', buffering=1) as f:

                            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                            f.write(f"{timestamp} - WARNING - Log file was created during refresh\n")

                            f.write(f"{timestamp} - INFO - Test log entry\n")

                            f.flush()

                        self.log_text.insert(tk.END, "Created new log file with test content\n", "INFO")

                    except Exception as create_e:

                        error_msg = f"Failed to create log file: {str(create_e)}"

                        self.log_text.insert(tk.END, error_msg + "\n", "ERROR")

        except Exception as read_e:

            error_msg = f"Error reading log file: {str(read_e)}"

            print(error_msg)

            self.log_text.insert(tk.END, error_msg + "\n", "ERROR")

            

            # Try to recover by creating a new log file

            try:

                with open(log_file, 'w', buffering=1) as f:

                    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                    f.write(f"{timestamp} - ERROR - Error reading previous log file: {str(read_e)}\n")

                    f.write(f"{timestamp} - INFO - Created new log file after error\n")

                    f.flush()

                self.log_text.insert(tk.END, "Created new log file after error\n", "INFO")

            except Exception as recovery_e:

                self.log_text.insert(tk.END, f"Failed to recover: {str(recovery_e)}\n", "CRITICAL")

        

        # Final status and UI update

        self.log_text.insert(tk.END, "----- End of Logs -----\n", "INFO")

        self.log_text.see("1.0")  # Scroll to top to show newest entries

        self.log_text.config(state=tk.DISABLED)  # Make text widget read-only again

        self.log_text.update()

        self.root.update_idletasks()

        print("=== LOG REFRESH COMPLETE ===\n")



    







    def clear_logs(self):

        """Clear the log file and reinitialize logging"""

        if messagebox.askyesno("Confirm", "Are you sure you want to clear the log file?"):

            # Get absolute path to log file

            log_dir = os.path.dirname(os.path.abspath(__file__))

            log_file = os.path.join(log_dir, 'gui_ids_ips.log')

            

            try:

                # First remove all existing file handlers to release file locks

                file_handlers = []

                for handler in logger.handlers[:]:

                    if isinstance(handler, logging.FileHandler):

                        handler.flush()

                        handler.close()

                        logger.removeHandler(handler)

                        file_handlers.append(handler)

                

                # Create a new empty log file with a header

                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                with open(log_file, 'w') as f:

                    f.write(f"=== LOG FILE CLEARED AT {timestamp} ===\n")

                    f.write(f"{timestamp} - INFO - Log file cleared by user\n")

                print(f"Cleared log file: {log_file}")

                

                # Create and add a new file handler

                formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

                new_handler = logging.FileHandler(log_file, mode='a')

                new_handler.setLevel(logging.DEBUG)

                new_handler.setFormatter(formatter)

                

                # Add custom emit method for immediate flushing

                orig_emit = new_handler.emit

                def flush_emit(record):

                    orig_emit(record)

                    new_handler.flush()

                new_handler.emit = flush_emit

                

                # Add the new handler to the logger

                logger.addHandler(new_handler)

                

                # Log a test message

                logger.info("Logging reinitialized after clearing log file")

                

                # Refresh the log display

                self.refresh_logs()

                

                # Show success message

                messagebox.showinfo("Success", "Log file has been cleared")

                

            except Exception as e:

                error_msg = f"Could not clear log file: {e}"

                print(f"Error clearing log file: {e}")

                

                # Try to log the error

                try:

                    logger.error(error_msg)

                except:

                    pass

                    

                # Show error message

                messagebox.showerror("Error", error_msg)







    











    def update_blocked_ips_display(self):

        """Update the blocked IPs treeview display"""

        from datetime import datetime

        

        # Clear the current display

        for item in self.blocked_tree.get_children():

            self.blocked_tree.delete(item)

        

        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        

        # Get block reasons from alerts

        block_reasons = {}

        for alert in self.alerts:

            if alert.get("blocked", False):

                ip = alert.get("src_ip")

                severity = alert.get("severity", "")

                if severity in ["high", "critical"]:

                    block_reasons[ip] = f"Blocked by {severity} alert"

        

        # Add all blocked IPs to the display

        for ip in sorted(self.blocked_ips):

            # Use alert reason if available, otherwise show as manually blocked

            reason = block_reasons.get(ip, "Manually blocked")

            self.blocked_tree.insert("", "end", values=(ip, reason, current_time))

        

        # Force GUI update

        self.blocked_tree.update()

        self.root.update_idletasks()

    

    def block_ip_manual(self):

        """Block an IP manually and update the display"""

        from datetime import datetime

        from firewall_utils import block_ip

        

        ip = self.block_ip_var.get().strip()

        if not ip:

            return

        

        logger.info(f"Manual IP block requested for: {ip}")

        

        try:

            # First check if IP is already in our blocked set

            if ip in self.blocked_ips:

                # Get the current reason for the block

                current_reason = None

                for item in self.blocked_tree.get_children():

                    values = self.blocked_tree.item(item)["values"]

                    if values[0] == ip:

                        current_reason = values[1]

                        break

                

                # Show appropriate message based on block reason

                if current_reason and ("high alert" in current_reason.lower() or "critical alert" in current_reason.lower()):

                    messagebox.showinfo("IP Status", f"Cannot manually block: This IP was already blocked due to {current_reason}")

                else:

                    messagebox.showinfo("IP Status", f"This IP is already manually blocked")

                return

            

            # Try to block at firewall level

            success, msg = block_ip(ip)

            print(f"DEBUG: Firewall block result: success={success}, msg={msg}")

            

            if success:

                # Add to GUI's blocked IPs set

                self.blocked_ips.add(ip)

                print(f"DEBUG: Added {ip} to GUI blocked_ips set")

                

                # Update IDS system if running

                if self.ids_system:

                    self.ids_system.detection_engine.blocked_ips.add(ip)

                    print(f"DEBUG: Added {ip} to IDS system blocked_ips")

                

                # Check for any existing alerts for this IP

                block_reason = "Manually blocked"

                for alert in self.alerts:

                    if alert.get("src_ip") == ip and alert.get("blocked", False):

                        severity = alert.get("severity", "")

                        if severity in ["high", "critical"]:

                            block_reason = f"Blocked by {severity} alert"

                            break

                

                # Update the display with the correct reason

                current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                self.update_blocked_ips_display()  # This will handle showing the correct reason

                print(f"DEBUG: Updated blocked IPs display")

                

                # Clear input field

                self.block_ip_var.set("")

                

                # Update blocked count if label exists

                if hasattr(self, 'blocked_label'):

                    self.blocked_label.config(text=str(len(self.blocked_ips)))

                

                # Show appropriate success message

                if "already" in msg.lower():

                    if block_reason != "Manually blocked":

                        messagebox.showinfo("Already Blocked", f"IP is already blocked: {block_reason}")

                    else:

                        messagebox.showinfo("Already Blocked", "IP is already manually blocked")

                else:

                    messagebox.showinfo("Success", "IP has been blocked successfully")

            else:

                messagebox.showerror("Error", msg)

                

        except Exception as e:

            print(f"DEBUG: Error in block_ip_manual: {str(e)}")

            import traceback

            traceback.print_exc()

            error_msg = f"Failed to block IP: {str(e)}"

            logger.error(error_msg)

            messagebox.showerror("Error", error_msg)







    def unblock_ip_manual(self):

        """Unblock an IP manually and update the display"""

        from firewall_utils import unblock_ip as firewall_unblock_ip

        

        ip = self.unblock_ip_var.get().strip()

        if not ip:

            return

            

        logger.info(f"Manual IP unblock requested for: {ip}")

        

        try:

            # Try to unblock at the firewall level

            print(f"DEBUG: Attempting to unblock IP {ip} at firewall")

            success, msg = firewall_unblock_ip(ip)

            

            if success:

                # Remove from GUI's blocked IPs set

                if ip in self.blocked_ips:

                    self.blocked_ips.discard(ip)  # Using discard instead of remove to avoid KeyError

                    print(f"DEBUG: Removed {ip} from GUI blocked_ips set")

                else:

                    print(f"DEBUG: Note: {ip} was not in GUI blocked_ips set")

                

                # Update IDS system if running

                if self.ids_system:

                    self.ids_system.detection_engine.blocked_ips.discard(ip)

                    print(f"DEBUG: Removed {ip} from IDS system blocked_ips")

                

                # Update the display

                self.update_blocked_ips_display()

                print(f"DEBUG: Updated blocked IPs display after unblock")

                

                # Clear input field

                self.unblock_ip_var.set("")

                

                messagebox.showinfo("Success", f"IP {ip} has been unblocked successfully")

            else:

                messagebox.showerror("Error", f"Failed to unblock IP: {msg}")

        except Exception as e:

            print(f"DEBUG: Error in unblock_ip_manual: {str(e)}")

            import traceback

            traceback.print_exc()

            error_msg = f"Failed to unblock IP: {str(e)}"

            logger.error(error_msg)

            messagebox.showerror("Error", error_msg)







    def unblock_all_ips(self):

        """Unblock all IPs and update the display"""

        from firewall_utils import unblock_ip as firewall_unblock_ip

        

        if not self.blocked_ips:

            messagebox.showinfo("Info", "No IPs are currently blocked")

            return



        if messagebox.askyesno("Confirm", "Are you sure you want to unblock all IPs?"):

            success_count = 0

            fail_count = 0

            

            # Make a copy of the list because we'll be modifying it

            ips_to_unblock = list(self.blocked_ips)

            print(f"DEBUG: Attempting to unblock all {len(ips_to_unblock)} IPs")

            

            for ip in ips_to_unblock:

                print(f"DEBUG: Attempting to unblock {ip} directly with firewall_utils")

                

                # Always try to unblock at the firewall level first

                try:

                    success, msg = firewall_unblock_ip(ip)

                    

                    if success:

                        # Remove from blocked list on success

                        if ip in self.blocked_ips:

                            self.blocked_ips.discard(ip)

                        

                        # Also try to unblock in backend if available

                        if self.ids_system:

                            self.ids_system.detection_engine.blocked_ips.discard(ip)

                            

                        success_count += 1

                        print(f"DEBUG: Successfully unblocked IP {ip}: {msg}")

                        logger.info(f"Successfully unblocked IP: {ip}")

                    else:

                        fail_count += 1

                        print(f"DEBUG: Failed to unblock IP {ip}: {msg}")

                        logger.warning(f"Failed to unblock IP: {ip} - {msg}")

                except Exception as e:

                    fail_count += 1

                    print(f"DEBUG: Exception while unblocking IP {ip}: {e}")

                    logger.error(f"Exception while unblocking IP {ip}: {e}")

            

            # Update display

            self.update_blocked_ips_display()

            print(f"DEBUG: Updated blocked IPs display after unblocking all")

            

            # Show results to user

            if fail_count == 0:

                messagebox.showinfo("Success", f"All {success_count} IPs have been unblocked successfully")

            else:

                messagebox.showwarning("Partial Success", 

                                      f"Unblocked {success_count} IPs, but failed to unblock {fail_count} IPs. " +

                                      "Check logs for details.")







    def export_blocked_ips(self):



        """Export blocked IPs to a file"""



        if not self.blocked_ips:



            messagebox.showinfo("Info", "No IPs to export")



            return



        try:



            filename = filedialog.asksaveasfilename(



                defaultextension=".txt",



                filetypes=[("Text files", "*.txt"), ("All files", "*.*")],



                title="Export Blocked IPs"



            )



            if not filename:



                return



            with open(filename, 'w') as f:



                for ip in self.blocked_ips:



                    f.write(f"{ip}\n")



            messagebox.showinfo("Success", f"Blocked IPs exported to {filename}")



        except Exception as e:



            messagebox.showerror("Error", f"Failed to export blocked IPs: {str(e)}")







    def import_blocked_ips(self):



        try:



            filename = filedialog.askopenfilename(



                filetypes=[("Text files", "*.txt"), ("All files", "*.*")],



                title="Import Blocked IPs"



            )



            if not filename:



                return



            imported = 0



            with open(filename, 'r') as f:



                for line in f:



                    ip = line.strip()



                    if ip:



                        self.blocked_ips.add(ip)



                        if self.ids_system:



                            self.ids_system.detection_engine.block_ip(ip)



                        imported += 1



            if self.ids_system:



                print("[DEBUG] Imported blocked IPs, syncing with backend...")



                self.sync_blocked_ips_with_backend()



            else:



                self.update_blocked_ips_display()



            messagebox.showinfo("Success", f"Imported {imported} blocked IPs")



        except Exception as e:







            messagebox.showerror("Error", f"Failed to import blocked IPs: {str(e)}")





    # ===== Graph Update Methods =====







    def update_packet_graph(self, frame):







        """Update the packet rate graph"""







        if not self.packet_counts or len(self.packet_counts) < 2:







            return







            







        # Calculate rates







        rates = []







        for i in range(1, len(self.packet_counts)):







            rate = self.packet_counts[i] - self.packet_counts[i-1]







            rates.append(rate)







            







        times = self.packet_times[1:]







        







        self.packet_plot.clear()







        self.packet_plot.plot(range(len(rates)), rates, marker='o')







        self.packet_plot.set_title('Packet Rate')







        self.packet_plot.set_xlabel('Time')







        self.packet_plot.set_ylabel('Packets/sec')







        







        # Set x-axis labels to show times







        if len(times) > 10:







            # Show only a subset of times to avoid overcrowding







            step = len(times) // 10







            tick_positions = range(0, len(times), step)







            tick_labels = [times[i] for i in range(0, len(times), step)]







            self.packet_plot.set_xticks(tick_positions)







            self.packet_plot.set_xticklabels(tick_labels, rotation=45)







        else:







            self.packet_plot.set_xticks(range(len(times)))







            self.packet_plot.set_xticklabels(times, rotation=45)







            







        self.packet_plot.grid(True)







        self.packet_canvas.draw()







    







    def update_alert_graph(self, frame):



        print("[DEBUG] update_alert_graph called")



       







        self.alert_plot.clear()



        self.alert_plot.set_title('Alert Rate')



        self.alert_plot.set_xlabel('Time')



        self.alert_plot.set_ylabel('Alerts/interval')



        self.alert_plot.grid(True)







        if not self.alert_counts or len(self.alert_counts) < 2:



            self.alert_plot.text(0.5, 0.5, "No data", ha='center', va='center', fontsize=16, transform=self.alert_plot.transAxes)



            self.alert_canvas.draw()



            return







        # Only plot the last 100 intervals for clarity



        plot_counts = self.alert_counts[-101:]



        rates = [plot_counts[i] - plot_counts[i-1] for i in range(1, len(plot_counts))]



        times = self.packet_times[-len(rates):] if len(self.packet_times) >= len(rates) else list(range(len(rates)))







        







        self.alert_plot.plot(times, rates, marker='o', color='red')



        if times:



            self.alert_plot.set_xlim(left=min(times), right=max(times))



        self.alert_plot.set_ylim(bottom=0)



        self.alert_canvas.draw()







    







    def update_protocol_chart(self):



        """Update the protocol distribution pie chart"""



        labels = []



        sizes = []



        for protocol, count in self.protocol_data.items():



            if count > 0:



                labels.append(protocol)



                sizes.append(count)



        self.protocol_plot.clear()



        if not sizes:



            self.protocol_plot.text(0.5, 0.5, "No data", ha='center', va='center', fontsize=16, transform=self.protocol_plot.transAxes)



        else:



            self.protocol_plot.pie(sizes, labels=labels, autopct='%1.1f%%', shadow=True, startangle=140)



        self.protocol_plot.set_title('Protocol Distribution')



        self.protocol_plot.axis('equal')  # Equal aspect ratio ensures that pie is drawn as a circle



        self.protocol_canvas.draw()







    







    # ===== Context Menu Handlers =====







    def show_alerts_context_menu(self, event):







        """Show context menu for alerts tree"""







        item = self.alerts_tree.identify_row(event.y)







        if item:







            self.alerts_tree.selection_set(item)







            self.alerts_context_menu.post(event.x_root, event.y_root)







    







    def show_packets_context_menu(self, event):







        """Show context menu for packets tree"""







        item = self.packets_tree.identify_row(event.y)







        if item:







            self.packets_tree.selection_set(item)







            self.packets_context_menu.post(event.x_root, event.y_root)







    







    def show_blocked_context_menu(self, event):







        """Show context menu for blocked IPs tree"""







        item = self.blocked_tree.identify_row(event.y)







        if item:







            self.blocked_tree.selection_set(item)







            self.blocked_context_menu.post(event.x_root, event.y_root)







    







    def block_selected_ip(self):

        ip = self.get_selected_ip()

        print(f"DEBUG: block_selected_ip called with IP: {ip}")

        if not ip:

            return

        try:

            success, msg = block_ip(ip)

        except Exception as e:

            print("DEBUG: Exception in block_ip:", e)

            messagebox.showerror("Firewall Block Exception", str(e))

            return

        if not success:

            messagebox.showerror("Firewall Block Failed", msg)

            return

        else:

            messagebox.showinfo("Firewall Block", msg)

        if self.ids_system:

            if self.ids_system.detection_engine.block_ip(ip):

                self.blocked_ips.add(ip)

                self.update_blocked_ips_display()









        """Block the IP from the selected alert"""







        ip = self.get_selected_ip()







        if ip:







            self.block_ip_var.set(ip)







            self.block_ip_manual()







    







    def block_selected_packet_ip(self):

        ip = self.get_selected_packet_ip()

        print(f"DEBUG: block_selected_packet_ip called with IP: {ip}")

        if not ip:

            return

        try:

            success, msg = block_ip(ip)

        except Exception as e:

            print("DEBUG: Exception in block_ip:", e)

            messagebox.showerror("Firewall Block Exception", str(e))

            return

        if not success:

            messagebox.showerror("Firewall Block Failed", msg)

            return

        else:

            messagebox.showinfo("Firewall Block", msg)

        if self.ids_system:

            if self.ids_system.detection_engine.block_ip(ip):

                self.blocked_ips.add(ip)

                self.update_blocked_ips_display()









        """Block the IP from the selected packet"""







        ip = self.get_selected_packet_ip()







        if ip:







            self.block_ip_var.set(ip)







            self.block_ip_manual()







    







    def unblock_selected_ip(self):







        """Unblock the selected IP"""







        ip = self.get_selected_blocked_ip()







        if ip:







            self.unblock_ip_var.set(ip)







            self.unblock_ip_manual()







    







    def get_selected_ip(self):







        """Get the IP from the selected alert"""







        selected = self.alerts_tree.selection()







        if not selected:







            return None







            







        item = self.alerts_tree.item(selected[0])







        values = item["values"]







        if len(values) >= 5:  # Make sure we have src_ip







            return values[4]  # src_ip is at index 4







        return None







    







    def get_selected_packet_ip(self):







        """Get the IP from the selected packet"""







        selected = self.packets_tree.selection()







        if not selected:







            return None







            







        item = self.packets_tree.item(selected[0])







        values = item["values"]







        if len(values) >= 3:  # Make sure we have src_ip







            return values[2]  # src_ip is at index 2







        return None







    







    def get_selected_blocked_ip(self):







        """Get the selected blocked IP"""







        selected = self.blocked_tree.selection()







        if not selected:







            return None







            







        item = self.blocked_tree.item(selected[0])







        values = item["values"]







        if values:







            return values[0]  # IP is at index 0







        return None







    







    def show_alert_details(self):







        """Show details of the selected alert"""







        selected = self.alerts_tree.selection()







        if not selected:







            return







            







        item = self.alerts_tree.item(selected[0])







        values = item["values"]







        if not values:







            return







            







        # Create detail window







        detail_window = tk.Toplevel(self.root)







        detail_window.title("Alert Details")







        detail_window.geometry("500x400")







        







        # Add details







        frame = ttk.Frame(detail_window, padding=10)







        frame.pack(fill=tk.BOTH, expand=True)







        







        row = 0







        for i, field in enumerate(["Time", "Severity", "Rule", "Description", "Source IP", "Destination IP"]):







            ttk.Label(frame, text=f"{field}:", font=("TkDefaultFont", 10, "bold")).grid(row=row, column=0, sticky=tk.W, padx=5, pady=5)







            ttk.Label(frame, text=values[i]).grid(row=row, column=1, sticky=tk.W, padx=5, pady=5)







            row += 1







        







        # Add close button







        ttk.Button(frame, text="Close", command=detail_window.destroy).grid(row=row, column=0, columnspan=2, pady=10)







    







    def copy_to_clipboard(self, text):







        """Copy text to clipboard"""







        if not text:







            return







            







        self.root.clipboard_clear()







        self.root.clipboard_append(text)







        self.root.update()  # Required to finalize clipboard transfer







    







    # ===== Menu Command Handlers =====







    def save_config(self):







        """Save configuration to a file"""







        try:







            filename = filedialog.asksaveasfilename(







                defaultextension=".json",







                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],







                title="Save Configuration"







            )







            







            if not filename:







                return







                







            config = {







                "interface": self.interface_var.get(),







                "mode": self.mode_var.get(),







                "log_level": self.config_log_level.get(),







                "log_file": self.config_log_file.get(),







                "notifications": self.config_notifications.get(),







                "notify_level": self.config_notify_level.get(),







                "port_scan_threshold": self.config_port_scan_threshold.get(),







                "dos_threshold": self.config_dos_threshold.get(),







                "timeframe": self.config_timeframe.get(),







                "blocked_ips": list(self.blocked_ips)







            }







            







            with open(filename, 'w') as f:







                json.dump(config, f, indent=4)







                







            messagebox.showinfo("Success", f"Configuration saved to {filename}")







        except Exception as e:







            messagebox.showerror("Error", f"Failed to save configuration: {str(e)}")







    







    def load_config(self):







        """Load configuration from a file"""







        try:







            filename = filedialog.askopenfilename(







                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],







                title="Load Configuration"







            )







            







            if not filename:







                return







                







            with open(filename, 'r') as f:







                config = json.load(f)







                







            # Apply configuration







            if "interface" in config and config["interface"] in self.interfaces:







                self.interface_var.set(config["interface"])







                







            if "mode" in config and config["mode"] in ["ids", "ips"]:







                self.mode_var.set(config["mode"])







                







            if "log_level" in config:







                self.config_log_level.set(config["log_level"])







                







            if "log_file" in config:







                self.config_log_file.set(config["log_file"])







                







            if "notifications" in config:







                self.config_notifications.set(config["notifications"])







                







            if "notify_level" in config:







                self.config_notify_level.set(config["notify_level"])







                







            if "port_scan_threshold" in config:







                self.config_port_scan_threshold.set(config["port_scan_threshold"])







                







            if "dos_threshold" in config:







                self.config_dos_threshold.set(config["dos_threshold"])







                







            if "timeframe" in config:







                self.config_timeframe.set(config["timeframe"])







                







            if "blocked_ips" in config:







                self.blocked_ips = set(config["blocked_ips"])







                self.update_blocked_ips_display()







                







            messagebox.showinfo("Success", "Configuration loaded successfully")







        except Exception as e:







            messagebox.showerror("Error", f"Failed to load configuration: {str(e)}")







    







    def export_logs(self):







        """Export logs to a file"""







        try:







            filename = filedialog.asksaveasfilename(







                defaultextension=".log",







                filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")],







                title="Export Logs"







            )







            







            if not filename:







                return







                







            # Copy the current log file







            if os.path.exists('gui_ids_ips.log'):







                with open('gui_ids_ips.log', 'r') as src, open(filename, 'w') as dst:







                    dst.write(src.read())







                    







                messagebox.showinfo("Success", f"Logs exported to {filename}")







            else:







                messagebox.showwarning("Warning", "No log file found to export")







        except Exception as e:







            messagebox.showerror("Error", f"Failed to export logs: {str(e)}")







    







    def on_exit(self):







        """Handle application exit"""







        if self.running:







            if not messagebox.askyesno("Confirm Exit", "The IDS/IPS system is still running. Are you sure you want to exit?"):







                return







            self.stop_system()







            







        self.root.quit()







        self.root.destroy()







    







    def clear_data(self):







        """Clear all data (alerts, packets, logs)"""







        if messagebox.askyesno("Confirm", "Are you sure you want to clear all data? This will reset alerts, packets, and statistics."):







            # Clear alerts







            self.alerts = []







            for item in self.alerts_tree.get_children():







                self.alerts_tree.delete(item)







                







            # Clear recent alerts text







            self.recent_alerts_text.config(state=tk.NORMAL)







            self.recent_alerts_text.delete(1.0, tk.END)







            self.recent_alerts_text.config(state=tk.DISABLED)







            







            # Clear recent packets text







            self.recent_packets_text.config(state=tk.NORMAL)







            self.recent_packets_text.delete(1.0, tk.END)







            self.recent_packets_text.config(state=tk.DISABLED)







            







            # Clear packets







            for item in self.packets_tree.get_children():







                self.packets_tree.delete(item)







                







            # Reset counters







            self.packet_count = 0







            self.alert_count = 0







            self.blocked_count = 0







            







            # Reset protocol data







            self.protocol_data = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'Other': 0}







            self.update_protocol_chart()







            







            # Reset graph data







            self.packet_times = []







            self.packet_counts = []







            self.alert_counts = []







            







            messagebox.showinfo("Success", "All data has been cleared")







    







1



if __name__ == "__main__":



    import tkinter as tk



    try:



        root = tk.Tk()



        app = IDSIPSGui(root)



        root.mainloop()



    except Exception as e:



        print("Error starting GUI:", e)

