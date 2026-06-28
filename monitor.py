"""
monitor.py
==========
Memantau aktivitas jaringan perangkat client yang terhubung ke hotspot
(lihat hotspot.py / hotspot_netsh.py) — yaitu situs / domain apa yang sedang
dibuka oleh client.

CARA KERJA (pasif, TANPA dekripsi)
----------------------------------
Script ini hanya membaca METADATA yang memang terlihat oleh operator jaringan:
  * Query DNS          -> nama domain yang client minta (mis. example.com)
  * TLS SNI (HTTPS)    -> hostname di handshake ClientHello (terkirim plaintext)
  * HTTP Host + path   -> untuk situs HTTP biasa (port 80)

Isi/konten halaman, password, dan data terenkripsi TIDAK dibuka. Ini setara
dengan fitur "lihat perangkat & situs" pada router rumah / Pi-hole.

ETIKA & LEGAL
-------------
Gunakan HANYA pada jaringan yang kamu miliki/operasikan sendiri dan untuk
tujuan sah (mis. monitoring jaringan rumah/lab/riset). Idealnya beri tahu
pengguna bahwa jaringan dipantau. Memantau traffic orang lain tanpa izin bisa
melanggar hukum/privasi.

PERSYARATAN
-----------
1. Windows + hotspot sudah aktif (hotspot.py).
2. Install Npcap (driver capture):  https://npcap.com  (centang "WinPcap API
   compatible" saat install).
3. Install scapy:   pip install scapy
4. Jalankan sebagai Administrator.

PEMAKAIAN
---------
    :: Lihat daftar interface dulu (cari interface hotspot)
    python monitor.py --list

    :: Mulai memantau (default filter subnet hotspot Windows 192.168.137.0/24)
    python monitor.py

    :: Pilih interface & file log tertentu
    python monitor.py --iface "Local Area Connection* 2" --logfile traffic.log
"""

import argparse
import ctypes
import datetime
import sys

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, DNS, DNSQR, Raw, get_if_list
except ImportError:
    print(
        "ERROR: package 'scapy' belum terpasang.\n"
        "       Install dulu:  pip install scapy\n"
        "       Dan pastikan Npcap sudah ter-install (https://npcap.com).\n"
    )
    sys.exit(1)

# Parser jaringan dipisah ke modul bersama (dipakai juga oleh capture.py).
from netparse import ip_in_subnet, extract_sni, extract_http


# ---------------------------------------------------------------------------
# Util
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_interfaces():
    print("=== Interface jaringan yang tersedia ===")
    try:
        from scapy.arch.windows import get_windows_if_list

        for i, dev in enumerate(get_windows_if_list()):
            name = dev.get("name", "?")
            desc = dev.get("description", "")
            ips = ",".join(dev.get("ips", []))
            print(f"  [{i}] name={name!r}")
            print(f"       desc={desc}")
            if ips:
                print(f"       ips ={ips}")
        print(
            "\nGunakan nilai 'name' sebagai --iface. Interface hotspot biasanya\n"
            "bernama seperti 'Local Area Connection* N' dengan IP 192.168.137.1."
        )
    except Exception:
        for name in get_if_list():
            print(f"  {name}")


# ---------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------
class TrafficMonitor:
    def __init__(self, network, prefix, logfile, dedup_seconds=10):
        self.network = network
        self.prefix = prefix
        self.logfile = open(logfile, "a", encoding="utf-8")
        self.dedup_seconds = dedup_seconds
        self._recent = {}  # (ip, kind, host) -> last_seen_epoch_seconds
        self._seen_clients = set()

    def _now(self):
        return datetime.datetime.now()

    def _should_log(self, key, ts):
        last = self._recent.get(key)
        epoch = ts.timestamp()
        if last is not None and (epoch - last) < self.dedup_seconds:
            return False
        self._recent[key] = epoch
        return True

    def _emit(self, ts, client_ip, kind, detail):
        if client_ip not in self._seen_clients:
            self._seen_clients.add(client_ip)
            print(f"[+] Client baru terdeteksi: {client_ip}")
        line = f"{ts:%Y-%m-%d %H:%M:%S}  {client_ip:<15}  {kind:<5}  {detail}"
        print(line)
        self.logfile.write(line + "\n")
        self.logfile.flush()

    def handle(self, pkt):
        # Hanya proses paket IPv4 dari client di subnet hotspot.
        if not pkt.haslayer(IP):
            return
        src = pkt[IP].src
        if not ip_in_subnet(src, self.network, self.prefix):
            return

        ts = self._now()

        # --- DNS query ---
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", "ignore").rstrip(".")
            except Exception:
                qname = str(pkt[DNSQR].qname)
            if qname and self._should_log((src, "DNS", qname), ts):
                self._emit(ts, src, "DNS", qname)
            return

        # --- TCP payload: HTTPS (SNI) atau HTTP ---
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            dport = pkt[TCP].dport

            if dport == 443 or (payload[:1] == b"\x16"):
                sni = extract_sni(payload)
                if sni and self._should_log((src, "HTTPS", sni), ts):
                    self._emit(ts, src, "HTTPS", sni)
                return

            if dport == 80:
                http = extract_http(payload)
                if http:
                    method, host, path = http
                    url = f"{host}{path}"
                    if self._should_log((src, "HTTP", url), ts):
                        self._emit(ts, src, "HTTP", f"{method} {url}")
                return

    def close(self):
        try:
            self.logfile.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    if not sys.platform.startswith("win"):
        print("Catatan: dirancang untuk Windows, tapi scapy juga jalan di OS lain.")

    parser = argparse.ArgumentParser(
        description="Pantau situs/domain yang dibuka client hotspot (pasif)."
    )
    parser.add_argument("--list", action="store_true", help="Tampilkan daftar interface")
    parser.add_argument("--iface", default=None, help="Nama interface hotspot")
    parser.add_argument(
        "--subnet",
        default="192.168.137.0/24",
        help="Subnet client hotspot (default ICS/Mobile Hotspot Windows)",
    )
    parser.add_argument(
        "--logfile", default="hotspot_traffic.log", help="File untuk menyimpan log"
    )
    args = parser.parse_args()

    if args.list:
        list_interfaces()
        return

    if not is_admin():
        print("ERROR: Butuh hak Administrator untuk capture paket (Run as administrator).")
        sys.exit(1)

    try:
        network, prefix_s = args.subnet.split("/")
        prefix = int(prefix_s)
    except ValueError:
        print("ERROR: format --subnet harus seperti 192.168.137.0/24")
        sys.exit(1)

    monitor = TrafficMonitor(network, prefix, args.logfile)

    print("=== Hotspot Traffic Monitor ===")
    print(f"  Subnet client : {args.subnet}")
    print(f"  Interface     : {args.iface or 'semua'}")
    print(f"  Log file      : {args.logfile}")
    print("  Hanya metadata (DNS / SNI / HTTP Host) yang dicatat. Tekan Ctrl+C untuk berhenti.\n")

    try:
        sniff(
            iface=args.iface,
            prn=monitor.handle,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("ERROR: Tidak bisa membuka interface. Pastikan Npcap ter-install & jalan sebagai admin.")
    except Exception as e:
        print(f"ERROR saat capture: {e}")
        print("Tips: cek nama --iface lewat 'python monitor.py --list' dan pastikan Npcap terpasang.")
    finally:
        monitor.close()
        print("\nMonitor dihentikan. Log tersimpan di:", args.logfile)


if __name__ == "__main__":
    main()
