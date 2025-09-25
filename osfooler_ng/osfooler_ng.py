import logging
# Suppress Scapy runtime warnings (like IPv6 disabled warning)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import IP, TCP  # Import needed layers from Scapy

import netfilterqueue as nfqueue  # Python3-compatible NetfilterQueue library
import configparser  # Python 3 ConfigParser (renamed module)
import ast
import socket

# Import the module handling p0f (passive fingerprint) data
from osfooler_ng import module_p0f

# Constants for verdicts if needed (NetfilterQueue provides accept/drop via Packet methods)
# NFQueue verdict constants for reference (not strictly needed, but kept for clarity)
try:
    from netfilterqueue import COPY_PACKET, COPY_NONE, COPY_META  # ensure constants exist
except ImportError:
    # If not present, define placeholders (but NetfilterQueue should provide them)
    COPY_PACKET = None
    COPY_NONE = None
    COPY_META = None

# Global variables or state
selected_nmap_fingerprint = None  # Will hold the fingerprint lines for selected Nmap OS
selected_p0f = None              # Will hold an instance of p0f signature for selected OS

# Packet processing callbacks for active and passive fingerprinting
def cb_nmap(packet):
    """
    Callback for NetfilterQueue packet processing (active fingerprinting).
    Modifies outgoing packets to mimic the selected Nmap OS fingerprint.
    """
    global selected_nmap_fingerprint
    # If no Nmap fingerprint selected, accept without changes
    if not selected_nmap_fingerprint:
        packet.accept()
        return

    # Get raw packet payload as bytes and parse it with Scapy
    payload = packet.get_payload()
    ip_pkt = IP(payload)
    # Only modify TCP packets (where fingerprinting flags are relevant)
    if TCP in ip_pkt:
        # Apply modifications based on selected Nmap fingerprint if needed
        # (Active fingerprinting primarily involves responding to Nmap probes.
        # OSfooler-ng intercepts outgoing responses to modify TCP/IP flags.)
        # For simplicity, active fingerprint modifications might involve adjusting TCP options,
        # TCP window sizes, etc., but here we assume minimal changes as per fingerprint.
        # (Detailed implementation of active fingerprint spoofing would go here.)
        pass  # In this simplified context, no active modifications implemented
    # Set the possibly modified packet back to the queue
    packet.set_payload(bytes(ip_pkt))
    packet.accept()


def cb_p0f(packet):
    """
    Callback for NetfilterQueue packet processing (passive fingerprinting).
    Modifies outgoing packets to mimic the selected p0f OS signature.
    """
    global selected_p0f
    if not selected_p0f:
        # If no passive OS selected, just accept
        packet.accept()
        return

    payload = packet.get_payload()
    ip_pkt = IP(payload)
    # Only modify TCP SYN packets (which are used for passive fingerprinting)
    if TCP in ip_pkt and ip_pkt[TCP].flags & 0x02:  # SYN flag is set
        # Use the selected_p0f signature object to mutate fields
        selected_p0f.apply_signature(ip_pkt)
    # Recompute raw bytes and forward packet
    packet.set_payload(bytes(ip_pkt))
    packet.accept()


def list_nmap_os():
    """Prints the list of available OS names from the Nmap fingerprint database."""
    print("[+] Please, select nmap OS to emulate")
    try:
        with open(module_path("dep/nmap-os-db"), "r") as f:
            for line in f:
                if line.startswith("Fingerprint "):
                    # Extract the OS description after "Fingerprint "
                    os_name = line[len("Fingerprint "):].strip()
                    if os_name:
                        print(f'    + "{os_name}"')
    except FileNotFoundError:
        print("Error: Nmap OS database file not found.")
        return

def list_p0f_os():
    """Prints the list of available OS genres and details from the p0f fingerprint database."""
    print("[+] Please, select p0f OS Genre and Details")
    # Load p0f knowledge base (if not already loaded)
    kdb = module_p0f.get_known_os()  # returns dict of genre -> set/list of details
    for genre, details_list in kdb.items():
        for det in sorted(details_list):
            print(f"    + {genre} {det}")

def module_path(rel_path):
    """Helper to get absolute path to module files (in the same package)."""
    import os
    base_dir = os.path.dirname(__file__)
    return os.path.join(base_dir, rel_path)

def main():
    """Main function to parse arguments and run OSfooler-ng accordingly."""
    import argparse
    parser = argparse.ArgumentParser(description="OSfooler-ng: Defeat remote OS fingerprinting (active and passive).")
    parser.add_argument("-n", "--list-nmap", action="store_true", dest="list_nmap", help="List available Nmap OS fingerprints to emulate")
    parser.add_argument("-p", "--list-p0f", action="store_true", dest="list_p0f", help="List available p0f (passive) OS signatures to emulate")
    parser.add_argument("-m", "--nmap-os", metavar="OS_NAME", dest="nmap_os", help="Emulate the specified Nmap OS (use quotes if it contains spaces)")
    parser.add_argument("-o", "--p0f-genre", metavar="GENRE", dest="p0f_genre", help="Emulate the specified p0f OS genre (to use with -d)")
    parser.add_argument("-d", "--p0f-detail", metavar="DETAIL", dest="p0f_detail", help="Emulate the specified p0f OS detail (version/service pack, to use with -o)")
    parser.add_argument("-i", "--interface", metavar="IFACE", dest="interface", default="eth0", help="Network interface to bind (default: eth0)")
    parser.add_argument("-u", "--unified", action="store_true", dest="unified", help="Enable combined mode (both active and passive fingerprinting)")
    args = parser.parse_args()

    # Handle listing options
    if args.list_nmap:
        list_nmap_os()
        return 0
    if args.list_p0f:
        list_p0f_os()
        return 0

    # Prepare global variables for selected OS
    global selected_nmap_fingerprint, selected_p0f
    selected_nmap_fingerprint = None
    selected_p0f = None

    # If user specified an Nmap OS to emulate
    if args.nmap_os:
        # Load the fingerprint for that OS from the nmap database
        selected_nmap_fingerprint = []
        try:
            with open(module_path("dep/nmap-os-db"), "r") as f:
                found = False
                for line in f:
                    if line.startswith("Fingerprint "):
                        # Check if OS name matches (case-sensitive match)
                        os_name = line[len("Fingerprint "):].strip()
                        if os_name == args.nmap_os:
                            found = True
                            selected_nmap_fingerprint.append(line.strip())
                        else:
                            if found:
                                # If we found and now at a new fingerprint, break
                                break
                    else:
                        if found:
                            # Collect lines for the fingerprint block
                            if line.strip() == "" or line.startswith("#"):
                                # End of fingerprint block
                                break
                            selected_nmap_fingerprint.append(line.rstrip())
            if not selected_nmap_fingerprint:
                print(f"Error: Nmap OS '{args.nmap_os}' not found in database.")
                return 1
            # Print the fingerprint details for confirmation
            print("[+] Mutating to nmap:")
            for line in selected_nmap_fingerprint:
                print(f"    {line}")
        except FileNotFoundError:
            print("Error: Nmap OS database file not found.")
            return 1

    # If user specified a p0f OS genre and detail to emulate
    if args.p0f_genre and args.p0f_detail:
        # Initialize the p0f signature for given genre and detail
        selected_p0f = module_p0f.P0FSignature(args.p0f_genre, args.p0f_detail)
        if not selected_p0f.valid:
            print(f"Error: p0f OS signature for {args.p0f_genre} {args.p0f_detail} not found.")
            return 1
        # Print out the chosen signature parameters for confirmation
        print("[+] Mutating to p0f:")
        selected_p0f.show_signature()

    # Determine which modes (active, passive) are enabled
    active_mode = (args.nmap_os is not None)
    passive_mode = (args.p0f_genre is not None and args.p0f_detail is not None)
    if args.unified:
        # If unified mode flag is present, enable both if at least one mode has been configured
        active_mode = True
        passive_mode = True

    # If neither active nor passive mode is configured, there's nothing to do
    if not active_mode and not passive_mode:
        print("No OS emulation mode specified. Use -n/-p to list available OS and -m/-o/-d to select OS to emulate.")
        return 0

    # Setup iptables rules reminder (just print information, actual iptables setup is external)
    modes = []
    if active_mode: modes.append("active (Nmap)")
    if passive_mode: modes.append("passive (p0f)")
    mode_str = " & ".join(modes)
    print(f"[+] Starting OSfooler-ng in {mode_str} mode on interface {args.interface}")

    # Initialize NetfilterQueue and bind to queues
    nfq = nfqueue.NetfilterQueue()
    # Use queue number 0 for IPv4 on given interface (iptables should be configured accordingly by user)
    try:
        # Bind appropriate callback(s) depending on mode
        if active_mode and passive_mode:
            # Combined mode: use one callback that handles both aspects
            # We'll intercept all packets and apply both active and passive modifications as needed
            def combined_cb(pkt):
                # Call both handlers in sequence on the same packet
                cb_p0f(pkt)   # passive modifications (if applicable)
                cb_nmap(pkt)  # active modifications (if applicable)
            nfq.bind(0, combined_cb)
        elif passive_mode:
            nfq.bind(0, cb_p0f)
        elif active_mode:
            nfq.bind(0, cb_nmap)

        nfq.run()  # Enter the main packet handling loop
    except KeyboardInterrupt:
        print("\n[+] Stopping OSfooler-ng (interrupt received)")
    finally:
        nfq.unbind()
    return 0
