
import pyfiglet
import sys
import socket
import errno
import time
import tkinter as tk
import threading
import queue
import ssl

from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, init
from tkinter import ttk

init(autoreset=True)

# ==========================================
# SCANNER SETTINGS
# ==========================================

MAX_WORKERS = 200
TIMEOUT = 0.75
UDP_TIMEOUT = 1.0
BANNER_TIMEOUT = 0.5
BATCH_SIZE = 1000

PORT_START = 1
PORT_END = 65535

# ==========================================
# USER CONFIGURATION
# ==========================================

def ask_yes_no(prompt):
    while True:
        answer = input(prompt).strip().lower()

        if answer in ("y", "yes"):
            return True

        if answer in ("n", "no"):
            return False

        print("Please enter Y or N.")


def ask_integer(prompt, minimum, maximum):
    while True:
        try:
            value = int(input(prompt).strip())

            if minimum <= value <= maximum:
                return value

            print(f"Enter a number between {minimum} and {maximum}.")

        except ValueError:
            print("Please enter a valid number.")


print(Fore.CYAN + pyfiglet.figlet_format("PORT SCANNER"))

# Protocol selection
if ask_yes_no("Scan with only TCP? (Y/n): "):
    SCAN_PROTOCOLS = ["TCP"]
else:
    while True:
        print("\nSelect scan type:")
        print("TCP(1)  UDP(2)  BOTH(3)")
        protocol_choice = input("Enter 1, 2, or 3: ").strip()

        if protocol_choice == "1":
            SCAN_PROTOCOLS = ["TCP"]
            break
        elif protocol_choice == "2":
            SCAN_PROTOCOLS = ["UDP"]
            break
        elif protocol_choice == "3":
            SCAN_PROTOCOLS = ["TCP", "UDP"]
            break
        else:
            print("Please enter 1, 2, or 3.")

print(Fore.GREEN + "Protocols selected: " + ", ".join(SCAN_PROTOCOLS))

# Worker configuration
if not ask_yes_no("Is 200 workers ok? (Y/N): "):
    MAX_WORKERS = ask_integer(
        "How many workers would you like? (1-1000): ",
        1,
        1000
    )

print(Fore.GREEN + f"Workers selected: {MAX_WORKERS}")

# Port range configuration
if not ask_yes_no("Is port range 1-65535 ok? (Y/N): "):

    PORT_START = ask_integer(
        "Enter starting port (1-65535): ",
        1,
        65535
    )

    PORT_END = ask_integer(
        "Enter ending port (1-65535): ",
        1,
        65535
    )

    while PORT_START > PORT_END:
        print(Fore.RED + "Ending port must be greater than or equal to starting port.")

        PORT_END = ask_integer(
            "Enter ending port again: ",
            1,
            65535
        )

TOTAL_PORTS = PORT_END - PORT_START + 1

# ==========================================
# SERVICE IDENTIFICATION
# ==========================================

COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS-RPC",
    139: "NETBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "ORACLE",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    5900: "VNC",
    5985: "WINRM",
    5986: "WINRM-HTTPS",
    6379: "REDIS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
    27017: "MONGODB",
    47001: "WINRM"
}

TLS_PORTS = {
    443, 465, 636, 853, 990,
    993, 995, 5986, 8443, 9443
}

HTTPS_PORTS = {
    443, 5986, 8443, 9443
}

HTTP_PORTS = {
    80, 3000, 5000, 5001, 8000,
    8008, 8080, 8081, 8088, 8888,
    9000, 5985, 5986, 47001
}

WINRM_PORTS = {5985, 5986, 47001}


def get_udp_probe(port):
    """Return a small, protocol-aware UDP probe where one is available."""

    # DNS query for example.com (standard A-record lookup).
    if port == 53:
        qname = b"".join(
            bytes([len(label)]) + label.encode("ascii")
            for label in "example.com".split(".")
        ) + b"\x00"

        dns_header = (
            b"\xCA\xFE"      # Transaction ID
            b"\x01\x00"      # Standard query, recursion desired
            b"\x00\x01"      # One question
            b"\x00\x00\x00\x00\x00\x00"
        )
        return dns_header + qname + b"\x00\x01\x00\x01"

    # NTP client request (48-byte client-mode packet).
    if port == 123:
        return b"\x1b" + (b"\x00" * 47)

    # SSDP discovery request. Some devices only answer multicast requests,
    # so a direct unicast probe may not receive a response.
    if port == 1900:
        return (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b'MAN: "ssdp:discover"\r\n'
            b"MX: 1\r\n"
            b"ST: ssdp:all\r\n\r\n"
        )

    # Basic SIP OPTIONS request.
    if port == 5060:
        return (
            f"OPTIONS sip:{hostname} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP scanner.invalid;branch=z9hG4bK-portscan\r\n"
            f"Max-Forwards: 1\r\n"
            f"From: <sip:scanner@scanner.invalid>;tag=portscan\r\n"
            f"To: <sip:{hostname}>\r\n"
            f"Call-ID: portscan@scanner.invalid\r\n"
            f"CSeq: 1 OPTIONS\r\n"
            f"Content-Length: 0\r\n\r\n"
        ).encode("ascii", errors="ignore")

    # An empty datagram is a generic probe. Many UDP services ignore it.
    return b""


def identify_udp_service(port, data):
    """Give a best-effort service label for a UDP response."""

    service = COMMON_SERVICES.get(port)

    if not service:
        try:
            service = socket.getservbyport(port, "udp").upper()
        except OSError:
            service = "UNKNOWN/UDP"

    if port == 53:
        return service, f"DNS response received ({len(data)} bytes)"

    if port == 123:
        return service, f"NTP response received ({len(data)} bytes)"

    decoded = data.decode("utf-8", errors="replace")
    clean_banner = " ".join(
        char if char.isprintable() else " "
        for char in decoded
    )
    clean_banner = " ".join(clean_banner.split())

    if clean_banner:
        return service, clean_banner[:150]

    return service, f"UDP response received ({len(data)} bytes; binary data)"


def identify_service(sock, port):

    service = COMMON_SERVICES.get(port)

    if not service:
        try:
            service = socket.getservbyport(port, "tcp").upper()
        except OSError:
            service = "UNKNOWN"

    probe_socket = sock

    try:
        sock.settimeout(BANNER_TIMEOUT)

        # TLS identification
        if port in TLS_PORTS:

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            probe_socket = context.wrap_socket(
                sock,
                server_hostname=hostname
            )

        # HTTP / HTTPS / WinRM detection
        if port in HTTP_PORTS:

            path = "/wsman" if port in WINRM_PORTS else "/"
            method = "OPTIONS" if port in WINRM_PORTS else "HEAD"

            request = (
                f"{method} {path} HTTP/1.0\r\n"
                f"Host: {hostname}\r\n"
                f"Connection: close\r\n\r\n"
            )

            probe_socket.sendall(request.encode())
            data = probe_socket.recv(2048)

        else:
            data = probe_socket.recv(1024)

        if not data:
            return service, ""

        decoded = data.decode(
            "utf-8",
            errors="replace"
        )

        lines = [
            line.strip()
            for line in decoded.splitlines()
            if line.strip()
        ]

        if not lines:
            return service, ""

        first_line = lines[0]

        # HTTP response identification
        if first_line.startswith("HTTP/"):

            if port in WINRM_PORTS:
                protocol = (
                    "WINRM/HTTPS"
                    if port in HTTPS_PORTS
                    else "WINRM/HTTP"
                )
            else:
                protocol = (
                    "HTTPS"
                    if port in HTTPS_PORTS
                    else "HTTP"
                )

            server_header = None
            auth_header = None

            for line in lines[1:]:

                if line.lower().startswith("server:"):
                    server_header = line.split(":", 1)[1].strip()

                if line.lower().startswith("www-authenticate:"):
                    auth_header = line.split(":", 1)[1].strip()

            if server_header:
                service = f"{protocol} ({server_header})"
            else:
                service = protocol

            banner_parts = [first_line]

            if server_header:
                banner_parts.append(f"Server: {server_header}")

            if auth_header:
                banner_parts.append(f"Authentication: {auth_header}")

            return service, " | ".join(banner_parts)[:180]

        # SSH identification
        if first_line.startswith("SSH-"):
            service = "SSH"

        clean_banner = "".join(
            char if char.isprintable() else " "
            for char in decoded
        )

        clean_banner = " ".join(clean_banner.split())

        printable_count = sum(
            char.isprintable()
            for char in decoded
        )

        if printable_count / max(len(decoded), 1) < 0.75:
            clean_banner = ""

        return service, clean_banner[:150]

    except (socket.timeout, socket.error, ssl.SSLError, OSError):
        return service, ""

    finally:
        if probe_socket is not sock:
            try:
                probe_socket.close()
            except OSError:
                pass


# ==========================================
# TARGET INPUT
# ==========================================

raw_input = input(
    "\nEnter the target IP or website URL: "
).strip()

if not raw_input:
    print(Fore.RED + "Invalid target!")
    sys.exit()

try:
    if "://" in raw_input:
        parsed = urlparse(raw_input)
    else:
        parsed = urlparse("//" + raw_input)

    hostname = parsed.hostname

except ValueError:
    hostname = None

if not hostname:
    print(Fore.RED + "Invalid hostname!")
    sys.exit()

try:
    target = socket.gethostbyname(hostname)

except socket.gaierror:
    print(Fore.RED + "Hostname could not be resolved!")
    sys.exit()

print("\n" + "-" * 65)
print("Scanning Target:", target)
print("Hostname:", hostname)
print("Started:", datetime.now())
print(f"Port Range: {PORT_START}-{PORT_END}")
print(f"Total Ports per protocol: {TOTAL_PORTS:,}")
print(f"Protocols: {', '.join(SCAN_PROTOCOLS)}")
print(f"Total scan attempts: {TOTAL_PORTS * len(SCAN_PROTOCOLS):,}")
print(f"Workers: {MAX_WORKERS}")
print("-" * 65)


# ==========================================
# SHARED SCANNER DATA
# ==========================================

results_queue = queue.Queue()

open_ports = []
ports_scanned = 0
udp_open_filtered = 0
udp_closed = 0
udp_filtered = 0
TOTAL_SCAN_TASKS = TOTAL_PORTS * len(SCAN_PROTOCOLS)

scan_finished = False
scan_interrupted = False
scanner_error = ""

scan_start = 0

state_lock = threading.Lock()
stop_event = threading.Event()


# ==========================================
# SCAN INDIVIDUAL PORT
# ==========================================

def scan_tcp_port(port):

    start = time.perf_counter()

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as s:

            s.settimeout(TIMEOUT)
            result = s.connect_ex((target, port))
            response = (time.perf_counter() - start) * 1000

            if result == 0:
                service, banner = identify_service(s, port)
                return port, "TCP", "OPEN", response, service, banner

            return port, "TCP", "CLOSED", response, "", ""

    except OSError:
        response = (time.perf_counter() - start) * 1000
        return port, "TCP", "FILTERED", response, "", ""


def scan_udp_port(port):
    """Scan UDP. A timeout is OPEN|FILTERED, not proof that it is closed."""

    start = time.perf_counter()
    service = COMMON_SERVICES.get(port, "UDP")

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        ) as s:

            s.settimeout(UDP_TIMEOUT)

            # UDP connect() does not perform a handshake. It sets the peer
            # and can allow the OS to report ICMP Port Unreachable errors.
            s.connect((target, port))
            s.send(get_udp_probe(port))

            try:
                data = s.recv(4096)
                response = (time.perf_counter() - start) * 1000
                service, banner = identify_udp_service(port, data)
                return port, "UDP", "OPEN", response, service, banner

            except socket.timeout:
                response = (time.perf_counter() - start) * 1000
                return port, "UDP", "OPEN|FILTERED", response, service, "No UDP response"

    except OSError as error:
        response = (time.perf_counter() - start) * 1000

        # Windows commonly reports ICMP Port Unreachable as WSAECONNRESET
        # (10054); Linux commonly reports ECONNREFUSED.
        winerror = getattr(error, "winerror", None)
        if error.errno == errno.ECONNREFUSED or winerror == 10054:
            return port, "UDP", "CLOSED", response, service, "ICMP Port Unreachable"

        return port, "UDP", "FILTERED", response, service, str(error)[:150]


def scan_port(port, protocol):
    if protocol == "TCP":
        return scan_tcp_port(port)
    return scan_udp_port(port)


# ==========================================
# BACKGROUND SCANNING THREAD
# ==========================================

def run_scanner():

    global ports_scanned
    global udp_open_filtered
    global udp_closed
    global udp_filtered
    global scan_finished
    global scan_interrupted
    global scanner_error
    global scan_start

    scan_start = time.perf_counter()

    try:

        with ThreadPoolExecutor(
            max_workers=MAX_WORKERS
        ) as executor:

            # Scan each selected protocol over the requested port range.
            for protocol in SCAN_PROTOCOLS:

                for batch_start in range(
                    PORT_START,
                    PORT_END + 1,
                    BATCH_SIZE
                ):

                    if stop_event.is_set():
                        break

                    batch_end = min(
                        batch_start + BATCH_SIZE,
                        PORT_END + 1
                    )

                    futures = [
                        executor.submit(scan_port, port, protocol)
                        for port in range(batch_start, batch_end)
                    ]

                    for future in as_completed(futures):

                        if stop_event.is_set():
                            for pending in futures:
                                pending.cancel()
                            break

                        if future.cancelled():
                            continue

                        try:
                            (
                                port,
                                result_protocol,
                                status,
                                response,
                                service,
                                banner
                            ) = future.result()

                        except Exception as error:
                            print(Fore.RED + f"\nScan error: {error}")
                            continue

                        is_open = status == "OPEN"

                        with state_lock:
                            ports_scanned += 1

                            if result_protocol == "UDP":
                                if status == "OPEN|FILTERED":
                                    udp_open_filtered += 1
                                elif status == "CLOSED":
                                    udp_closed += 1
                                elif status == "FILTERED":
                                    udp_filtered += 1

                            # Only confirmed open ports are placed in the
                            # results table. UDP timeouts are summarized below.
                            if is_open:
                                result = (
                                    result_protocol,
                                    port,
                                    response,
                                    service,
                                    banner
                                )
                                open_ports.append(result)
                                results_queue.put(result)

                            current_scanned = ports_scanned
                            current_open = len(open_ports)
                            current_udp_open_filtered = udp_open_filtered

                        if is_open:
                            print(
                                Fore.GREEN +
                                f"\n[OPEN] {port}/{result_protocol.lower()} | "
                                f"{service} | {response:.2f} ms"
                            )

                        if current_scanned % 100 == 0:
                            elapsed = time.perf_counter() - scan_start
                            speed = current_scanned / elapsed if elapsed else 0

                            print(
                                Fore.RED +
                                f"\rScanned: {current_scanned:,}/{TOTAL_SCAN_TASKS:,} "
                                f"| Open: {current_open} "
                                f"| UDP open|filtered: {current_udp_open_filtered} "
                                f"| Speed: {speed:.0f} attempts/sec",
                                end="",
                                flush=True
                            )

                if stop_event.is_set():
                    break

    except Exception as error:
        scanner_error = str(error)
        print(Fore.RED + f"\nScanner error: {error}")

    finally:
        with state_lock:
            scan_interrupted = stop_event.is_set()
            scan_finished = True

        results_queue.put(None)


# ==========================================
# CREATE RESULTS WINDOW
# ==========================================

root = tk.Tk()

root.title("Port Scanner - Service Detection")
root.geometry("850x560")
root.minsize(650, 400)
root.configure(bg="#171717")

title = tk.Label(
    root,
    text="PORT SCANNER",
    font=("Consolas", 20, "bold"),
    fg="#00ff66",
    bg="#171717"
)

title.pack(pady=(15, 5))

target_label = tk.Label(
    root,
    text=f"Target: {hostname} ({target})",
    font=("Consolas", 10),
    fg="white",
    bg="#171717"
)

target_label.pack()

stats_label = tk.Label(
    root,
    text="Waiting for scan...",
    font=("Consolas", 11),
    fg="#00ccff",
    bg="#171717",
    justify="center"
)

stats_label.pack(pady=12)


# ==========================================
# RESULTS TABLE
# ==========================================

frame = tk.Frame(
    root,
    bg="#171717"
)

frame.pack(
    fill=tk.BOTH,
    expand=True,
    padx=15,
    pady=10
)

style = ttk.Style(root)
style.theme_use("clam")

style.configure(
    "Treeview",
    background="#101010",
    foreground="#00ff66",
    fieldbackground="#101010",
    rowheight=27,
    font=("Consolas", 10)
)

style.configure(
    "Treeview.Heading",
    background="#292929",
    foreground="white",
    font=("Consolas", 10, "bold")
)

style.map(
    "Treeview",
    background=[("selected", "#333333")],
    foreground=[("selected", "#ffffff")]
)

columns = (
    "protocol",
    "port",
    "service",
    "response",
    "banner"
)

port_list = ttk.Treeview(
    frame,
    columns=columns,
    show="headings",
    selectmode="browse"
)

port_list.heading("protocol", text="PROTOCOL")
port_list.heading("port", text="PORT")
port_list.heading("service", text="SERVICE")
port_list.heading("response", text="RESPONSE")
port_list.heading("banner", text="SERVICE BANNER / DETAILS")

port_list.column("protocol", width=85, anchor="center")
port_list.column("port", width=75, anchor="center")
port_list.column("service", width=160, anchor="w")
port_list.column("response", width=105, anchor="center")
port_list.column("banner", width=390, anchor="w")

port_list.tag_configure(
    "open",
    foreground="#00ff66",
    background="#101010"
)

vertical_scroll = ttk.Scrollbar(
    frame,
    orient="vertical",
    command=port_list.yview
)

horizontal_scroll = ttk.Scrollbar(
    frame,
    orient="horizontal",
    command=port_list.xview
)

port_list.configure(
    yscrollcommand=vertical_scroll.set,
    xscrollcommand=horizontal_scroll.set
)

vertical_scroll.pack(
    side=tk.RIGHT,
    fill=tk.Y
)

horizontal_scroll.pack(
    side=tk.BOTTOM,
    fill=tk.X
)

port_list.pack(
    side=tk.LEFT,
    fill=tk.BOTH,
    expand=True
)

status_label = tk.Label(
    root,
    text="Scanner running...",
    font=("Consolas", 10),
    fg="#aaaaaa",
    bg="#171717"
)

status_label.pack(pady=12)


# ==========================================
# UPDATE RESULTS WINDOW
# ==========================================

def update_window():

    while True:

        try:

            result = results_queue.get_nowait()

            if result is None:
                break

            protocol, port, response, service, banner = result

            port_list.insert(
                "",
                tk.END,
                values=(
                    protocol,
                    port,
                    service,
                    f"{response:.2f} ms",
                    banner if banner else "No banner received"
                ),
                tags=("open",)
            )

            children = port_list.get_children()

            if children:
                port_list.see(children[-1])

        except queue.Empty:
            break

    with state_lock:

        scanned = ports_scanned
        open_count = len(open_ports)
        current_udp_open_filtered = udp_open_filtered
        current_udp_closed = udp_closed
        current_udp_filtered = udp_filtered
        finished = scan_finished
        interrupted = scan_interrupted
        error = scanner_error

    elapsed = (
        time.perf_counter() - scan_start
        if scan_start else 0
    )

    speed = scanned / elapsed if elapsed else 0

    stats_label.config(
        text=(
            f"Scanned: {scanned:,}/{TOTAL_SCAN_TASKS:,}\n"
            f"Confirmed Open Ports: {open_count}\n"
            + (f"UDP Open|Filtered (no response): {current_udp_open_filtered}\n"
               f"UDP Closed (ICMP unreachable): {current_udp_closed}\n"
               f"UDP Filtered/Other Errors: {current_udp_filtered}\n"
               if "UDP" in SCAN_PROTOCOLS else "")
            + f"Elapsed: {elapsed:.1f}s | Speed: {speed:.0f} attempts/sec"
        )
    )

    if finished:

        if error:
            status_label.config(
                text=f"SCAN ERROR: {error}",
                fg="#ff5555"
            )

        elif interrupted:
            status_label.config(
                text="SCAN INTERRUPTED",
                fg="#ffaa00"
            )

        else:
            status_label.config(
                text=f"SCAN COMPLETE - {open_count} OPEN PORTS FOUND",
                fg="#00ff66"
            )

    else:
        root.after(100, update_window)


# ==========================================
# WINDOW CLOSE HANDLING
# ==========================================

def close_window():

    stop_event.set()
    root.destroy()


root.protocol(
    "WM_DELETE_WINDOW",
    close_window
)


# ==========================================
# START SCANNER
# ==========================================

scanner_thread = threading.Thread(
    target=run_scanner,
    daemon=True
)

scanner_thread.start()

update_window()

try:

    root.mainloop()

except KeyboardInterrupt:

    stop_event.set()

    try:
        root.destroy()
    except tk.TclError:
        pass

scanner_thread.join()


# ==========================================
# FINAL RESULTS
# ==========================================

total_time = (
    time.perf_counter() - scan_start
    if scan_start else 0
)

with state_lock:
    final_ports = sorted(
        open_ports,
        key=lambda item: (item[0], item[1])
    )

    final_scanned = ports_scanned
    final_udp_open_filtered = udp_open_filtered
    final_udp_closed = udp_closed
    final_udp_filtered = udp_filtered
    final_interrupted = scan_interrupted
    final_error = scanner_error

print("\n\n" + "=" * 70)
print(Fore.CYAN + "SCAN COMPLETE")
print("=" * 70)

print(Fore.GREEN + "\nCONFIRMED OPEN PORTS:")

if final_ports:
    for protocol, port, response, service, banner in final_ports:
        print(
            Fore.GREEN +
            f"\nPort {port:<7} {protocol:<5} "
            f"{service:<25} {response:.2f} ms"
        )

        if banner:
            print(Fore.WHITE + f"    Details: {banner}")
else:
    print(Fore.RED + "No confirmed open ports found.")

# Statistics
print("\n" + "-" * 70)
print(Fore.CYAN + "SCAN STATISTICS")
print("-" * 70)

print(f"Target: {target}")
print(f"Hostname: {hostname}")
print(f"Protocols: {', '.join(SCAN_PROTOCOLS)}")
print(f"Port Range: {PORT_START}-{PORT_END}")
print(f"Workers: {MAX_WORKERS}")
print(f"Scan Attempts: {final_scanned:,}/{TOTAL_SCAN_TASKS:,}")
print(f"Confirmed Open Ports: {len(final_ports)}")

if "UDP" in SCAN_PROTOCOLS:
    print(f"UDP Open|Filtered (no response): {final_udp_open_filtered}")
    print(f"UDP Closed (ICMP Port Unreachable): {final_udp_closed}")
    print(f"UDP Filtered/Other Errors: {final_udp_filtered}")
    print("Note: UDP silence does not prove a port is closed.")

print(f"Total Scan Time: {total_time:.2f} seconds")

if final_scanned and total_time > 0:
    print(
        f"Scan Speed: {final_scanned / total_time:.2f} attempts/second"
    )

if final_ports:
    average = sum(item[2] for item in final_ports) / len(final_ports)
    fastest = min(item[2] for item in final_ports)
    slowest = max(item[2] for item in final_ports)

    print(f"Average Response Time (confirmed open): {average:.2f} ms")
    print(f"Fastest Response: {fastest:.2f} ms")
    print(f"Slowest Response: {slowest:.2f} ms")

if final_interrupted:
    print(Fore.YELLOW + "Scan was stopped before completion.")

if final_error:
    print(Fore.RED + f"Scanner error: {final_error}")

print("-" * 70)
# made by CL
