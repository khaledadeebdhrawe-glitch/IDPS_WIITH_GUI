import subprocess



def block_ip(ip_address):

    """Block an IP at the firewall using iptables, only if not already present."""

    # Check if the IP is already blocked

    check_cmd = ['sudo', 'iptables', '-C', 'INPUT', '-s', ip_address, '-j', 'DROP']

    add_cmd = ['sudo', 'iptables', '-I', 'INPUT', '-s', ip_address, '-j', 'DROP']

    

    try:

        # First check if IP is already blocked

        subprocess.run(check_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # IP is already blocked, return true with appropriate message

        return True, f"IP {ip_address} is already in the firewall block list"

    except subprocess.CalledProcessError:

        # Rule does not exist, try to add it

        try:

            subprocess.run(add_cmd, check=True)

            return True, f"Successfully blocked IP {ip_address}"

        except subprocess.CalledProcessError as e:

            if "permission denied" in str(e).lower():

                return False, f"Permission denied while trying to block IP. Please check sudo permissions."

            return False, f"Failed to block IP: {str(e)}"

    except Exception as e:

        return False, f"Unexpected error while blocking IP: {str(e)}"





def unblock_ip(ip_address):

    """Unblock an IP at the firewall using iptables."""

    cmd = [

        'sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'

    ]

    try:

        subprocess.run(cmd, check=True)

        return True, f"Unblocked IP {ip_address}"

    except subprocess.CalledProcessError as e:

        return False, str(e)



def reload_firewall():

    """Reload the firewall (useful for some Linux distros, e.g., Kali)."""

    cmds = [

        ['sudo', 'systemctl', 'reload', 'iptables'], # For distros with iptables service

        ['sudo', 'service', 'iptables', 'reload'],   # Alternative

        ['sudo', 'netfilter-persistent', 'reload'],  # Debian/Ubuntu

    ]

    for cmd in cmds:

        try:

            subprocess.run(cmd, check=True)

            return True, f"Reloaded firewall using: {' '.join(cmd)}"

        except Exception:

            continue

    return False, "Could not reload firewall using known commands. Try manually."

import subprocess



def block_ip(ip_address):

    """Block an IP at the firewall using iptables, only if not already present."""

    # Check if the IP is already blocked

    check_cmd = ['sudo', 'iptables', '-C', 'INPUT', '-s', ip_address, '-j', 'DROP']

    add_cmd = ['sudo', 'iptables', '-I', 'INPUT', '-s', ip_address, '-j', 'DROP']

    

    try:

        # First check if IP is already blocked

        subprocess.run(check_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # IP is already blocked, return true with appropriate message

        return True, f"IP {ip_address} is already in the firewall block list"

    except subprocess.CalledProcessError:

        # Rule does not exist, try to add it

        try:

            subprocess.run(add_cmd, check=True)

            return True, f"Successfully blocked IP {ip_address}"

        except subprocess.CalledProcessError as e:

            if "permission denied" in str(e).lower():

                return False, f"Permission denied while trying to block IP. Please check sudo permissions."

            return False, f"Failed to block IP: {str(e)}"

    except Exception as e:

        return False, f"Unexpected error while blocking IP: {str(e)}"





def unblock_ip(ip_address):

    """Unblock an IP at the firewall using iptables."""

    cmd = [

        'sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'

    ]

    try:

        subprocess.run(cmd, check=True)

        return True, f"Unblocked IP {ip_address}"

    except subprocess.CalledProcessError as e:

        return False, str(e)



def reload_firewall():

    """Reload the firewall (useful for some Linux distros, e.g., Kali)."""

    cmds = [

        ['sudo', 'systemctl', 'reload', 'iptables'], # For distros with iptables service

        ['sudo', 'service', 'iptables', 'reload'],   # Alternative

        ['sudo', 'netfilter-persistent', 'reload'],  # Debian/Ubuntu

    ]

    for cmd in cmds:

        try:

            subprocess.run(cmd, check=True)

            return True, f"Reloaded firewall using: {' '.join(cmd)}"

        except Exception:

            continue

    return False, "Could not reload firewall using known commands. Try manually."

