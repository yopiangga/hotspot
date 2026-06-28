"""
capture.py
==========
Merekam (capture) paket REQUEST & RESPONSE dari lalu lintas client hotspot ke
file, sebagai bukti/akuntabilitas untuk mencegah penyalahgunaan jaringan.

DUA KELUARAN
------------
1. File .pcap  : SEMUA paket (dua arah: client->internet dan internet->client),
   tersimpan utuh dan bisa dibuka di Wireshark / tshark untuk analisis forensik.
   File dirotasi otomatis (per ukuran) dan jumlahnya dibatasi agar disk aman.
2. Log teks    : ringkasan REQUEST/RESPONSE yang TERBACA (plaintext):
       - HTTP request  : metode, host, path
       - HTTP response : status code, content-type
       - DNS query     : domain
       - HTTPS         : hostname (SNI) — hanya nama, isinya tetap terenkripsi.

CATATAN soal HTTPS/enkripsi
---------------------------
Isi traffic HTTPS/TLS TIDAK didekripsi (tidak ada MITM). Yang terbaca hanya
metadata (domain/SNI). Paket terenkripsi tetap tersimpan apa adanya di .pcap
sebagai catatan, tapi isinya tidak bisa dibaca tanpa kunci. Ini disengaja:
merekam untuk akuntabilitas, BUKAN membobol enkripsi orang.

ETIKA & LEGAL (penting)
-----------------------
* Gunakan HANYA pada jaringan milik/operasimu sendiri & untuk tujuan sah
  (mencegah penyalahgunaan, forensik insiden).
* File .pcap bisa berisi data sensitif (mis. form HTTP plaintext). SIMPAN
  dengan aman, batasi akses, dan hapus sesuai kebijakan retensi.
* Sebaiknya beri tahu pengguna jaringan bahwa traffic direkam. Merekam traffic
  orang lain tanpa izin dapat melanggar hukum/privasi.

PERSYARATAN
-----------
1. Windows + hotspot aktif (hotspot.py).
2. Install Npcap: https://npcap.com (centang "WinPcap API compatible").
3. pip install scapy
4. Jalankan sebagai Administrator.

PEMAKAIAN
---------
    :: Lihat interface (cari interface hotspot, IP 192.168.137.1)
    python capture.py --list

    :: Rekam ke folder ./captures (default), rotasi 50MB, simpan 20 file terakhir
    python capture.py

    :: Pilih interface & parameter
    python capture.py --iface "Local Area Connection* 2" --outdir captures ^
        --rotate-size 100 --max-files 10

    :: Hanya log teks terbaca, tanpa file .pcap
    python capture.py --no-pcap

    :: Rekam hanya satu client tertentu
    python capture.py --client 192.168.137.45
"""

import argparse
import ctypes
import datetime
import os
import sys

try:
    from scapy.all import sniff, PcapWriter, IP, TCP, UDP, DNS, DNSQR, Raw, get_if_list
except ImportError:
    print(
        "ERROR: package 'scapy' belum terpasang.\n"
        "       Install dulu:  pip install scapy\n"
        "       Dan pastikan Npcap sudah ter-install (https://npcap.com).\n"
    )
    sys.exit(1)

from netparse import (
    ip_in_subnet,
    extract_sni,
    extract_http,
    extract_http_response,
)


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
            print(f"  [{i}] name={dev.get('name', '?')!r}")
            print(f"       desc={dev.get('description', '')}")
            ips = ",".join(dev.get("ips", []))
            if ips:
                print(f"       ips ={ips}")
        print(
            "\nGunakan nilai 'name' sebagai --iface. Interface hotspot biasanya\n"
            "'Local Area Connection* N' dengan IP 192.168.137.1."
        )
    except Exception:
        for name in get_if_list():
            print(f"  {name}")


# ---------------------------------------------------------------------------
# Penulis PCAP dengan rotasi & batas jumlah file
# ---------------------------------------------------------------------------
class PcapRotator:
    """
    Menulis paket ke file .pcap dan otomatis membuat file baru bila ukuran
    melewati `rotate_bytes`. Jumlah file dijaga maksimal `max_files`
    (file paling lama dihapus -> ring buffer agar disk tidak penuh).
    """

    def __init__(self, outdir, prefix, rotate_bytes, max_files):
        self.outdir = outdir
        self.prefix = prefix
        self.rotate_bytes = rotate_bytes
        self.max_files = max_files
        self.files = []          # daftar path terurut (lama -> baru)
        self.writer = None
        self.bytes_written = 0
        self.seq = 0
        os.makedirs(outdir, exist_ok=True)
        self._open_new()

    def _open_new(self):
        self.seq += 1
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"{self.prefix}_{ts}_{self.seq:03d}.pcap"
        path = os.path.join(self.outdir, fname)
        self.writer = PcapWriter(path, append=False, sync=True)
        self.current_path = path
        self.bytes_written = 0
        self.files.append(path)
        self._prune()
        print(f"[pcap] menulis ke: {path}")

    def _prune(self):
        while len(self.files) > self.max_files:
            old = self.files.pop(0)
            try:
                os.remove(old)
                print(f"[pcap] hapus file lama: {old}")
            except OSError:
                pass

    def write(self, pkt):
        self.writer.write(pkt)
        try:
            self.bytes_written += len(pkt)
        except Exception:
            self.bytes_written += 1500
        if self.bytes_written >= self.rotate_bytes:
            self.close()
            self._open_new()

    def close(self):
        if self.writer is not None:
            try:
                self.writer.close()
            except Exception:
                pass
            self.writer = None


# ---------------------------------------------------------------------------
# Capture engine
# ---------------------------------------------------------------------------
class Capturer:
    def __init__(self, network, prefix_len, client, outdir, pcap_prefix,
                 rotate_bytes, max_files, http_logfile, write_pcap):
        self.network = network
        self.prefix_len = prefix_len
        self.client = client  # opsional: batasi ke satu IP client
        self.write_pcap = write_pcap
        self.rotator = (
            PcapRotator(outdir, pcap_prefix, rotate_bytes, max_files)
            if write_pcap else None
        )
        self.http_log = open(http_logfile, "a", encoding="utf-8") if http_logfile else None
        self.packets = 0
        self.bytes_total = 0

    def _belongs_to_client(self, ip_src, ip_dst):
        """True bila paket terkait subnet hotspot (dan client tertentu bila diset)."""
        if self.client:
            return self.client in (ip_src, ip_dst)
        return (
            ip_in_subnet(ip_src, self.network, self.prefix_len)
            or ip_in_subnet(ip_dst, self.network, self.prefix_len)
        )

    def _log(self, line):
        print(line)
        if self.http_log:
            self.http_log.write(line + "\n")
            self.http_log.flush()

    def handle(self, pkt):
        if not pkt.haslayer(IP):
            return
        ip_src = pkt[IP].src
        ip_dst = pkt[IP].dst
        if not self._belongs_to_client(ip_src, ip_dst):
            return

        # 1) Simpan paket utuh ke pcap (request maupun response).
        if self.rotator is not None:
            try:
                self.rotator.write(pkt)
            except Exception:
                pass
        self.packets += 1
        self.bytes_total += len(pkt)

        # 2) Ekstrak bagian yang TERBACA untuk log teks.
        ts = datetime.datetime.now()
        from_client = ip_in_subnet(ip_src, self.network, self.prefix_len)
        arrow = "REQ " if from_client else "RESP"

        # DNS query (request)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", "ignore").rstrip(".")
            except Exception:
                qname = str(pkt[DNSQR].qname)
            self._log(f"{ts:%H:%M:%S} {arrow} {ip_src} -> {ip_dst}  DNS   {qname}")
            return

        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)

            # HTTPS ClientHello -> SNI (request)
            if payload[:1] == b"\x16":
                sni = extract_sni(payload)
                if sni:
                    self._log(f"{ts:%H:%M:%S} {arrow} {ip_src} -> {ip_dst}  HTTPS {sni}")
                return

            # HTTP request (plaintext)
            req = extract_http(payload)
            if req:
                method, host, path = req
                self._log(
                    f"{ts:%H:%M:%S} REQ  {ip_src} -> {ip_dst}  HTTP  {method} {host}{path}"
                )
                return

            # HTTP response (plaintext)
            resp = extract_http_response(payload)
            if resp:
                status, reason, ctype, _clen = resp
                ct = f" [{ctype}]" if ctype else ""
                self._log(
                    f"{ts:%H:%M:%S} RESP {ip_src} -> {ip_dst}  HTTP  {status} {reason}{ct}"
                )
                return

    def close(self):
        if self.rotator is not None:
            self.rotator.close()
        if self.http_log:
            self.http_log.close()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Rekam paket request/response client hotspot (pcap + log)."
    )
    parser.add_argument("--list", action="store_true", help="Tampilkan daftar interface")
    parser.add_argument("--iface", default=None, help="Nama interface hotspot")
    parser.add_argument(
        "--subnet", default="192.168.137.0/24",
        help="Subnet client hotspot (default ICS/Mobile Hotspot Windows)",
    )
    parser.add_argument("--client", default=None, help="Rekam hanya IP client ini")
    parser.add_argument("--outdir", default="captures", help="Folder file .pcap")
    parser.add_argument("--prefix", default="hotspot", help="Awalan nama file .pcap")
    parser.add_argument(
        "--rotate-size", type=float, default=50.0,
        help="Rotasi .pcap setiap N megabyte (default 50)",
    )
    parser.add_argument(
        "--max-files", type=int, default=20,
        help="Maksimum jumlah file .pcap yang disimpan (default 20)",
    )
    parser.add_argument(
        "--http-log", default="capture_http.log",
        help="File log request/response terbaca (kosongkan untuk nonaktif)",
    )
    parser.add_argument("--no-pcap", action="store_true", help="Jangan tulis file .pcap")
    args = parser.parse_args()

    if args.list:
        list_interfaces()
        return

    if not is_admin():
        print("ERROR: Butuh hak Administrator untuk capture paket (Run as administrator).")
        sys.exit(1)

    try:
        network, prefix_s = args.subnet.split("/")
        prefix_len = int(prefix_s)
    except ValueError:
        print("ERROR: format --subnet harus seperti 192.168.137.0/24")
        sys.exit(1)

    capturer = Capturer(
        network=network,
        prefix_len=prefix_len,
        client=args.client,
        outdir=args.outdir,
        pcap_prefix=args.prefix,
        rotate_bytes=int(args.rotate_size * 1024 * 1024),
        max_files=args.max_files,
        http_logfile=(args.http_log or None),
        write_pcap=not args.no_pcap,
    )

    # BPF filter di level driver -> hanya tangkap traffic subnet hotspot (hemat CPU).
    bpf = None if args.client else f"net {args.subnet}"
    if args.client:
        bpf = f"host {args.client}"

    print("=== Hotspot Packet Capture ===")
    print(f"  Interface : {args.iface or 'semua'}")
    print(f"  Subnet    : {args.subnet}" + (f"  (client {args.client})" if args.client else ""))
    print(f"  PCAP      : {'NONAKTIF' if args.no_pcap else args.outdir + os.sep}")
    if not args.no_pcap:
        print(f"  Rotasi    : {args.rotate_size} MB, simpan {args.max_files} file terakhir")
    print(f"  Log HTTP  : {args.http_log or 'NONAKTIF'}")
    print("  Merekam request & response. Tekan Ctrl+C untuk berhenti.\n")

    try:
        sniff(iface=args.iface, filter=bpf, prn=capturer.handle, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("ERROR: Tidak bisa membuka interface. Pastikan Npcap ter-install & jalan sebagai admin.")
    except Exception as e:
        print(f"ERROR saat capture: {e}")
        print("Tips: cek nama --iface lewat 'python capture.py --list' dan pastikan Npcap terpasang.")
    finally:
        capturer.close()
        print(
            f"\nSelesai. {capturer.packets} paket "
            f"({capturer.bytes_total/1024/1024:.2f} MB) direkam."
        )
        if not args.no_pcap:
            print(f"File .pcap ada di folder: {args.outdir}{os.sep} (buka dengan Wireshark)")


if __name__ == "__main__":
    main()
