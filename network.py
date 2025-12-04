# -----------------------------------------
# NETWORK PACKET ANALYZER & VISUALIZER
# (with Application Info + Detail View)
# -----------------------------------------

import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import scrolledtext
from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, ARP, Raw, DNS, DNSQR
import matplotlib.pyplot as plt
from collections import Counter
import csv

# ----------- Packet Storage -----------
packet_count = Counter()
captured_packets = []   # list of dicts for table/CSV
raw_packets = []        # list of original Scapy packets (same order)

# ----------- Packet Processing Function -----------
def process_packet(packet):
    """
    Processes each captured packet, extracts protocol & application details,
    and stores them in captured_packets list.
    Also keeps the raw Scapy packet in raw_packets for full detail display.
    """
    src_mac = dst_mac = "N/A"
    src_ip = dst_ip = "N/A"
    src_port = dst_port = "N/A"

    proto_name = "OTHER"   # Layer 3/4 protocol
    app_proto = "Unknown"  # Application protocol (HTTP, DNS, etc.)
    app_info = ""          # Human-readable info string

    # ---------------- Data Link Layer ----------------
    if packet.haslayer(Ether):
        ether = packet[Ether]
        src_mac = ether.src
        dst_mac = ether.dst

    # ---------------- Network Layer ----------------
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        # ------------- Transport Layer -------------
        if packet.haslayer(TCP):
            proto_name = "TCP"
            tcp_layer = packet[TCP]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport

            # ---------- Guess Application by Port ----------
            if src_port in [80, 8080, 8000] or dst_port in [80, 8080, 8000]:
                app_proto = "HTTP"
            elif src_port in [443] or dst_port in [443]:
                app_proto = "HTTPS"
            elif src_port in [21] or dst_port in [21]:
                app_proto = "FTP"
            elif src_port in [22] or dst_port in [22]:
                app_proto = "SSH"
            elif src_port in [25, 587] or dst_port in [25, 587]:
                app_proto = "SMTP"
            elif src_port in [110] or dst_port in [110]:
                app_proto = "POP3"
            elif src_port in [143] or dst_port in [143]:
                app_proto = "IMAP"
            else:
                app_proto = "TCP-App"

            # ---------- HTTP detailed parsing ----------
            if packet.haslayer(Raw):
                try:
                    data = packet[Raw].load.decode(errors="ignore")
                    http_methods = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH")
                    if data.startswith(http_methods):
                        app_proto = "HTTP"
                        lines = data.split("\r\n")
                        request_line = lines[0] if lines else ""
                        host = ""
                        for line in lines:
                            if line.lower().startswith("host:"):
                                host = line.split(":", 1)[1].strip()
                                break
                        if host:
                            app_info = f"{request_line} | Host: {host}"
                        else:
                            app_info = request_line
                except Exception:
                    pass

        elif packet.haslayer(UDP):
            proto_name = "UDP"
            udp_layer = packet[UDP]
            src_port = udp_layer.sport
            dst_port = udp_layer.dport

            # ---------- Guess Application by Port ----------
            if src_port == 53 or dst_port == 53:
                app_proto = "DNS"
            elif src_port in [67, 68] or dst_port in [67, 68]:
                app_proto = "DHCP"
            elif src_port in [123] or dst_port in [123]:
                app_proto = "NTP"
            else:
                app_proto = "UDP-App"

            # ---------- DNS detailed parsing ----------
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                app_proto = "DNS"
                try:
                    qname = packet[DNSQR].qname.decode()
                except Exception:
                    qname = str(packet[DNSQR].qname)
                app_info = f"DNS Query: {qname}"

        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
            app_proto = "ICMP"

    elif packet.haslayer(ARP):
        proto_name = "ARP"
        app_proto = "ARP"

    # ---------- Default Info if still empty ----------
    if not app_info:
        # Basic 5-tuple style description
        app_info = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto_name})"

    # Extra fallback: use Scapy summary if everything is N/A
    if src_ip == "N/A" and dst_ip == "N/A":
        app_info = packet.summary()

    # -------- Count protocol (Layer 3/4) --------
    packet_count[proto_name] += 1

    # -------- Store for table --------
    captured_packets.append({
        "Protocol": proto_name,
        "App Proto": app_proto,
        "Src MAC": src_mac,
        "Dst MAC": dst_mac,
        "Src IP": src_ip,
        "Dst IP": dst_ip,
        "Src Port": src_port,
        "Dst Port": dst_port,
        "Info": app_info
    })

    raw_packets.append(packet)

# ----------- Start Capture -----------
def start_capture(duration):
    try:
        sniff(prn=process_packet, store=False, timeout=duration)
        messagebox.showinfo("Capture Complete", f"Captured {len(captured_packets)} packets.")
        update_table()
    except PermissionError:
        messagebox.showerror("Error", "Run as Administrator/root to capture packets.")

# ----------- Update Table -----------
def update_table():
    for row in tree.get_children():
        tree.delete(row)
    for pkt in captured_packets:
        tree.insert("", tk.END, values=(
            pkt["Protocol"],
            pkt["App Proto"],
            pkt["Src MAC"], pkt["Dst MAC"],
            pkt["Src IP"], pkt["Dst IP"],
            pkt["Src Port"], pkt["Dst Port"],
            pkt["Info"]
        ))

# ----------- Save to CSV -----------
def save_csv():
    with open("captured_packets.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Protocol", "App Proto", "Src MAC", "Dst MAC",
                         "Src IP", "Dst IP", "Src Port", "Dst Port", "Info"])
        for pkt in captured_packets:
            writer.writerow([
                pkt["Protocol"], pkt["App Proto"], pkt["Src MAC"], pkt["Dst MAC"],
                pkt["Src IP"], pkt["Dst IP"], pkt["Src Port"], pkt["Dst Port"], pkt["Info"]
            ])
    messagebox.showinfo("Saved", "Packets saved to captured_packets.csv")

# ----------- Show Statistics -----------
def show_statistics():
    if not packet_count:
        messagebox.showwarning("No Data", "No packets captured yet.")
        return
    protocols = list(packet_count.keys())
    counts = list(packet_count.values())
    plt.figure(figsize=(6, 6))
    plt.pie(counts, labels=protocols, autopct='%1.1f%%', startangle=140)
    plt.title("Protocol Distribution")
    plt.show()

# ----------- Packet Detail Window -----------
def show_packet_details(event):
    """Open a new window showing full details of the selected packet."""
    selected_item = tree.focus()
    if not selected_item:
        return

    index = tree.index(selected_item)
    if index < 0 or index >= len(captured_packets):
        return

    pkt_info = captured_packets[index]
    scapy_pkt = raw_packets[index]

    detail_win = tk.Toplevel(root)
    detail_win.title(f"Packet Details #{index}")
    detail_win.geometry("800x600")

    info_frame = tk.Frame(detail_win)
    info_frame.pack(fill="x", padx=10, pady=5)

    row = 0
    for key in ["Protocol", "App Proto", "Src MAC", "Dst MAC",
                "Src IP", "Dst IP", "Src Port", "Dst Port"]:
        tk.Label(info_frame, text=f"{key}:", font=("Arial", 9, "bold")).grid(row=row, column=0, sticky="w")
        tk.Label(info_frame, text=str(pkt_info.get(key, "N/A")), font=("Arial", 9)).grid(row=row, column=1, sticky="w")
        row += 1

    tk.Label(info_frame, text="Info:", font=("Arial", 9, "bold")).grid(row=row, column=0, sticky="nw")
    tk.Label(info_frame, text=str(pkt_info.get("Info", "")),
             font=("Arial", 9), wraplength=600, justify="left").grid(row=row, column=1, sticky="w")
    row += 1

    tk.Label(detail_win, text="Raw Scapy Packet Details:", font=("Arial", 10, "bold")).pack(anchor="w", padx=10, pady=(5, 0))

    text_area = scrolledtext.ScrolledText(detail_win, wrap="word", font=("Consolas", 9))
    text_area.pack(fill="both", expand=True, padx=10, pady=5)

    try:
        scapy_details = scapy_pkt.show(dump=True)
    except Exception as e:
        scapy_details = f"Error showing packet details: {e}"

    text_area.insert("1.0", scapy_details)
    text_area.config(state="disabled")

# ----------- GUI Setup -----------
root = tk.Tk()
root.title("Smart Network Packet Analyzer & Visualizer")
root.geometry("1200x550")

frame = tk.Frame(root)
frame.pack(pady=10)

tk.Label(frame, text="Capture Duration (seconds):").grid(row=0, column=0)
duration_entry = tk.Entry(frame)
duration_entry.insert(0, "10")
duration_entry.grid(row=0, column=1)

tk.Button(frame, text="Start Capture",
          command=lambda: start_capture(int(duration_entry.get()))).grid(row=0, column=2, padx=5)
tk.Button(frame, text="Save CSV", command=save_csv).grid(row=0, column=3, padx=5)
tk.Button(frame, text="Show Statistics", command=show_statistics).grid(row=0, column=4, padx=5)

columns = ("Protocol", "App Proto", "Src MAC", "Dst MAC",
           "Src IP", "Dst IP", "Src Port", "Dst Port", "Info")
tree = ttk.Treeview(root, columns=columns, show="headings", height=15)

for col in columns:
    tree.heading(col, text=col)
    tree.column(col, width=140 if col == "Info" else 120)

tree.pack(fill="both", expand=True)

tree.bind("<Double-1>", show_packet_details)

root.mainloop()