
import pyfiglet
import sys
import socket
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
print(f"Total Ports: {TOTAL_PORTS:,}")
print(f"Workers: {MAX_WORKERS}")
print("-" * 65)


# ==========================================
# SHARED SCANNER DATA
# ==========================================

results_queue = queue.Queue()

open_ports = []
ports_scanned = 0

scan_finished = False
scan_interrupted = False
scanner_error = ""

scan_start = 0

state_lock = threading.Lock()
stop_event = threading.Event()


# ==========================================
# SCAN INDIVIDUAL PORT
# ==========================================

def scan_port(port):

    start = time.perf_counter()

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as s:

            s.settimeout(TIMEOUT)

            result = s.connect_ex((target, port))

            response = (
                time.perf_counter() - start
            ) * 1000

            if result == 0:

                service, banner = identify_service(s, port)

                return (
                    port,
                    True,
                    response,
                    service,
                    banner
                )

            return port, False, response, "", ""

    except OSError:

        response = (
            time.perf_counter() - start
        ) * 1000

        return port, False, response, "", ""


# ==========================================
# BACKGROUND SCANNING THREAD
# ==========================================

def run_scanner():

    global ports_scanned
    global scan_finished
    global scan_interrupted
    global scanner_error
    global scan_start

    scan_start = time.perf_counter()

    try:

        with ThreadPoolExecutor(
            max_workers=MAX_WORKERS
        ) as executor:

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
                    executor.submit(scan_port, port)
                    for port in range(
                        batch_start,
                        batch_end
                    )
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
                            is_open,
                            response,
                            service,
                            banner
                        ) = future.result()

                    except Exception as error:
                        print(
                            Fore.RED +
                            f"\nScan error: {error}"
                        )
                        continue

                    with state_lock:

                        ports_scanned += 1

                        if is_open:

                            result = (
                                port,
                                response,
                                service,
                                banner
                            )

                            open_ports.append(result)
                            results_queue.put(result)

                        current_scanned = ports_scanned
                        current_open = len(open_ports)

                    # Terminal output for open ports
                    if is_open:

                        print(
                            Fore.GREEN +
                            f"\n[OPEN] {port}/tcp | "
                            f"{service} | "
                            f"{response:.2f} ms"
                        )

                    # Progress indicator
                    if current_scanned % 100 == 0:

                        elapsed = (
                            time.perf_counter() - scan_start
                        )

                        speed = (
                            current_scanned / elapsed
                            if elapsed else 0
                        )

                        print(
                            Fore.RED +
                            f"\rScanned: {current_scanned:,}/{TOTAL_PORTS:,} "
                            f"| Open: {current_open} "
                            f"| Speed: {speed:.0f} ports/sec",
                            end="",
                            flush=True
                        )

    except Exception as error:

        scanner_error = str(error)

        print(
            Fore.RED +
            f"\nScanner error: {error}"
        )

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

port_list.heading("port", text="PORT")
port_list.heading("service", text="SERVICE")
port_list.heading("response", text="RESPONSE")
port_list.heading("banner", text="SERVICE BANNER / DETAILS")

port_list.column("port", width=80, anchor="center")
port_list.column("service", width=190, anchor="w")
port_list.column("response", width=110, anchor="center")
port_list.column("banner", width=400, anchor="w")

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

            port, response, service, banner = result

            port_list.insert(
                "",
                tk.END,
                values=(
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
            f"Scanned: {scanned:,}/{TOTAL_PORTS:,}\n"
            f"Open Ports: {open_count}\n"
            f"Elapsed: {elapsed:.1f}s | "
            f"Speed: {speed:.0f} ports/sec"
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
        key=lambda item: item[0]
    )

    final_scanned = ports_scanned
    final_interrupted = scan_interrupted
    final_error = scanner_error

print("\n\n" + "=" * 70)
print(Fore.CYAN + "SCAN COMPLETE")
print("=" * 70)

print(Fore.GREEN + "\nOPEN PORTS:")

if final_ports:

    for port, response, service, banner in final_ports:

        print(
            Fore.GREEN +
            f"\nPort {port:<7} "
            f"{service:<25} "
            f"{response:.2f} ms"
        )

        if banner:

            print(
                Fore.WHITE +
                f"    Banner: {banner}"
            )

else:

    print(Fore.RED + "No open ports found.")

# Statistics
print("\n" + "-" * 70)
print(Fore.CYAN + "SCAN STATISTICS")
print("-" * 70)

print(f"Target: {target}")
print(f"Hostname: {hostname}")
print(f"Port Range: {PORT_START}-{PORT_END}")
print(f"Workers: {MAX_WORKERS}")
print(f"Ports Scanned: {final_scanned:,}/{TOTAL_PORTS:,}")
print(f"Open Ports: {len(final_ports)}")
print(f"Total Scan Time: {total_time:.2f} seconds")

if final_scanned and total_time > 0:

    print(
        f"Scan Speed: "
        f"{final_scanned / total_time:.2f} ports/second"
    )

if final_ports:

    average = sum(
        response
        for _, response, _, _ in final_ports
    ) / len(final_ports)

    fastest = min(
        response
        for _, response, _, _ in final_ports
    )

    slowest = max(
        response
        for _, response, _, _ in final_ports
    )

    print(f"Average Connection Time: {average:.2f} ms")
    print(f"Fastest Connection: {fastest:.2f} ms")
    print(f"Slowest Connection: {slowest:.2f} ms")

if final_interrupted:
    print(Fore.YELLOW + "Scan was stopped before completion.")

if final_error:
    print(Fore.RED + f"Scanner error: {final_error}")

print("-" * 70)
#made by CL
