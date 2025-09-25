import os
import ast

# P0F signature structure:
# We'll load the fingerprints from the files p0f.fp, p0fa.fp, p0fr.fp in dep directory.
# The p0f database format (v2) consists of lines where each line is a signature:
# <os genre>:<os detail>:<traffic direction>:<ttl>:<df>:<window size modulus>:<options>:<quirks>:<pclass>
# We will parse these to allow matching by genre and detail.
# For simplicity, we'll focus on OS genre and detail matching.

# Global store for known OS signatures from p0f databases
_known_os = None  # will hold a dict {genre: set of details}

def load_p0f_db():
    """Load p0f signatures from file into memory if not already loaded."""
    global _known_os
    if _known_os is not None:
        return
    _known_os = {}
    base_dir = os.path.dirname(__file__)
    files = ["dep/p0f.fp", "dep/p0fa.fp", "dep/p0fr.fp"]
    for fname in files:
        path = os.path.join(base_dir, fname)
        try:
            with open(path, "r") as f:
                for line in f:
                    if not line or line.startswith("#"):
                        continue
                    parts = [p.strip() for p in line.split(":")]
                    if len(parts) < 8:
                        continue  # not a valid signature line
                    genre = parts[0]
                    detail = parts[1]
                    # Add to known OS dictionary
                    if genre and detail:
                        _known_os.setdefault(genre, set()).add(detail)
        except FileNotFoundError:
            # If some p0f files are missing, skip them
            continue

def get_known_os():
    """Return a dictionary of known OS genres to available details from p0f DB."""
    load_p0f_db()
    return _known_os if _known_os is not None else {}

class P0FSignature:
    """
    Represents a selected p0f OS signature (passive fingerprint parameters).
    After initialization, 'valid' indicates if a matching signature was found.
    """
    def __init__(self, genre, detail):
        self.genre = genre
        self.detail = detail
        self.ttl = None
        self.df = None
        self.window_mod = None
        self.options = None
        self.quirks = None
        self.valid = False
        # Load all signatures if not already
        load_p0f_db()
        # Try to find matching signature
        if _known_os and genre in _known_os and detail in _known_os[genre]:
            # If OS is known, we will pick the first signature from file that matches it
            sig = self._find_signature_line(genre, detail)
            if sig:
                self._parse_signature(sig)
                self.valid = True

    def _find_signature_line(self, genre, detail):
        """Find the first signature line in p0f database files matching the given genre and detail."""
        base_dir = os.path.dirname(__file__)
        files = ["dep/p0f.fp", "dep/p0fa.fp", "dep/p0fr.fp"]
        for fname in files:
            path = os.path.join(base_dir, fname)
            try:
                with open(path, "r") as f:
                    for line in f:
                        if not line or line.startswith("#"):
                            continue
                        if line.startswith(f"{genre}:{detail}:"):
                            return line.strip()
            except FileNotFoundError:
                continue
        return None

    def _parse_signature(self, sig_line):
        """Parse a p0f signature line into fields."""
        parts = sig_line.split(":")
        # [0]=genre, [1]=detail, [2]=direction, [3]=ttl, [4]=df, [5]=window modulus, [6]=options, [7]=quirks, [8]=pclass
        # (pclass may not always be present in older versions)
        if len(parts) >= 8:
            self.ttl = parts[3]
            self.df = parts[4]
            self.window_mod = parts[5]
            self.options = parts[6]
            self.quirks = parts[7]
        elif len(parts) >= 7:
            # If quirks not separate (older format with 7 fields)
            self.ttl = parts[3]
            self.df = parts[4]
            self.window_mod = parts[5]
            self.options = parts[6]
            self.quirks = ""  # no quirks
        # Convert numeric fields if needed
        try:
            if self.ttl is not None:
                self.ttl = int(self.ttl)
        except ValueError:
            self.ttl = None
        # DF is either Y or N
        if self.df is not None:
            self.df = self.df.upper()
        # window_mod may be a number or '*' (any)
        try:
            if self.window_mod and self.window_mod != "*":
                self.window_mod = int(self.window_mod)
        except ValueError:
            self.window_mod = None
        # options string (like M*,N,W,S) - we'll keep as string for now
        # quirks string - keep as is

    def apply_signature(self, ip_packet):
        """
        Apply this signature's characteristics to the given Scapy IP packet (which should be a TCP SYN).
        Modifies the packet in-place.
        """
        # Set TTL if specified
        if self.ttl is not None:
            ip_packet.ttl = self.ttl
        # Set DF (Don't Fragment) flag if specified
        if self.df == "Y":
            ip_packet.flags |= 0x02  # DF flag in IP
        elif self.df == "N":
            ip_packet.flags &= ~0x02
        # Set window size if specified and applicable
        if self.window_mod and ip_packet.haslayer(TCP):
            # If window_mod is a number, set window to that exact value, or if it's a modulus like 64*,
            # this may not be directly indicated. For simplicity, if '*' in string, ignore.
            if isinstance(self.window_mod, int):
                ip_packet[TCP].window = self.window_mod
        # TCP options ordering and options content could be adjusted if needed using self.options.
        # For simplicity, not implementing reordering of TCP options here.
        return

    def show_signature(self):
        """Print out the parameters of this signature."""
        print(f"    OS Genre: {self.genre}, Detail: {self.detail}")
        if self.ttl is not None:
            print(f"    TTL: {self.ttl}")
        if self.df is not None:
            print(f"    DF: {self.df}")
        if self.window_mod is not None:
            print(f"    Window size mod: {self.window_mod}")
        if self.options is not None:
            # Show options in hex if they are raw or as string
            opts = self.options
            try:
                # If options string contains non-alphanumeric (like bytes), attempt to show hex
                opts_bytes = opts.encode('utf-8', errors='ignore')
                opts_hex = opts_bytes.hex()
            except Exception:
                opts_hex = str(opts)
            print(f"    TCP Options pattern: {opts_hex}")
        if self.quirks is not None:
            print(f"    Quirks: {self.quirks}")
