"""
dns_server.py
=============
Server DNS sendiri untuk client yang terhubung ke hotspot (lihat hotspot.py).

Ini adalah "forwarding DNS resolver": menerima query DNS dari client,
meneruskannya ke DNS upstream (mis. 8.8.8.8 / 1.1.1.1), lalu mengembalikan
jawaban ke client. Sambil itu ia:
  * CUSTOM DNS (PRIORITAS TERTINGGI) -> arahkan domain ke IP yang kamu mau,
    mis. a.com -> 192.168.0.1. Dicek paling awal (mengalahkan blocklist, cache,
    dan upstream). Mendukung IPv4 (A), IPv6 (AAAA), banyak IP, dan wildcard
    (*.a.com). Bersifat authoritative: domain custom tidak diteruskan ke upstream.
  * MENCATAT setiap query (IP client + domain + tipe) -> logging akurat,
    lebih andal daripada sniffing pasif.
  * CACHE jawaban -> resolusi lebih cepat & hemat bandwidth.
  * (opsional) BLOKIR domain dari blocklist -> mengembalikan sinkhole/NXDOMAIN.

URUTAN PRIORITAS:  CUSTOM DNS  ->  BLOCKLIST  ->  CACHE  ->  UPSTREAM

Hanya butuh standard library Python (socket, struct, threading) — tanpa pip.

ETIKA & LEGAL
-------------
Gunakan pada jaringan milik/operasimu sendiri untuk tujuan sah. Logging DNS
mengungkap domain yang dikunjungi client; sebaiknya beri tahu penggunanya.

AGAR CLIENT MEMAKAI DNS INI
---------------------------
Client perlu diarahkan ke server ini. Pilihan termudah:
  * Di perangkat client, set DNS manual ke IP gateway hotspot (default Windows
    Mobile Hotspot/ICS = 192.168.137.1).
Catatan: Windows ICS sudah menjalankan DNS-proxy sendiri di 192.168.137.1:53.
Jika port 53 di IP itu sdipakai, jalankan server ini dengan:
  * --listen 192.168.137.1   (bind khusus ke IP hotspot), atau
  * --port 5353 untuk uji coba (lalu set DNS client ke IP:5353 — tidak semua
    perangkat bisa DNS non-standar; untuk produksi tetap port 53).

PEMAKAIAN (jalankan sebagai Administrator agar bisa bind port 53)
-----------------------------------------------------------------
    python dns_server.py
    python dns_server.py --upstream 1.1.1.1 --logfile dns.log
    python dns_server.py --listen 192.168.137.1 --blocklist blocklist.txt
    python dns_server.py --custom custom_dns.txt

Format blocklist.txt : satu domain per baris (baris diawali '#' = komentar).
Format custom_dns.txt: "a.com 192.168.0.1" ATAU "192.168.0.1 a.com" (urutan
                       bebas, dipisah spasi). Boleh banyak baris. Dukungan:
                         a.com          192.168.0.1     -> A record
                         *.a.com        192.168.0.1     -> semua subdomain a.com
                         situs.com      2606:4700::1111 -> AAAA (IPv6)
                         multi.com      10.0.0.1        -> baris lain utk IP tambahan
                         multi.com      10.0.0.2
                       Baris diawali '#' = komentar.
"""

import argparse
import datetime
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

QTYPE_NAMES = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 2: "NS", 12: "PTR", 33: "SRV"}


# ---------------------------------------------------------------------------
# Parsing query DNS (cukup bagian header + question pertama)
# ---------------------------------------------------------------------------
def parse_query(data: bytes):
    """
    Kembalikan dict: id, opcode, rd, qname, qtype, qclass, question_bytes.
    question_bytes = QNAME+QTYPE+QCLASS (untuk disalin ke response).
    """
    if len(data) < 12:
        raise ValueError("paket terlalu pendek")
    (tid, flags, qd, an, ns, ar) = struct.unpack(">HHHHHH", data[:12])
    opcode = (flags >> 11) & 0xF
    rd = (flags >> 8) & 1

    idx = 12
    labels = []
    while True:
        if idx >= len(data):
            raise ValueError("QNAME tidak lengkap")
        length = data[idx]
        if length == 0:
            idx += 1
            break
        if (length & 0xC0) == 0xC0:  # kompresi tidak diharapkan di question
            idx += 2
            break
        labels.append(data[idx + 1: idx + 1 + length].decode("ascii", "ignore"))
        idx += 1 + length
    qtype, qclass = struct.unpack(">HH", data[idx: idx + 4])
    question_bytes = data[12: idx + 4]
    return {
        "id": tid,
        "opcode": opcode,
        "rd": rd,
        "qname": ".".join(labels),
        "qtype": qtype,
        "qclass": qclass,
        "question": question_bytes,
    }


def build_response(q, rcode=0, answers=b"", ancount=0):
    """Bangun paket response DNS dari info query."""
    flags = (1 << 15) | (q["opcode"] << 11) | (q["rd"] << 8) | (1 << 7) | (rcode & 0xF)
    header = struct.pack(">HHHHHH", q["id"], flags, 1, ancount, 0, 0)
    return header + q["question"] + answers


def build_a_answer(ip: str, ttl: int = 300) -> bytes:
    """Satu record jawaban tipe A yang menunjuk QNAME (pointer ke offset 12)."""
    return (
        b"\xc0\x0c"                      # pointer ke nama di offset 12
        + struct.pack(">HHI", 1, 1, ttl) # TYPE=A, CLASS=IN, TTL
        + struct.pack(">H", 4)           # RDLENGTH
        + socket.inet_aton(ip)           # RDATA
    )


def ip_version(addr: str):
    """Kembalikan 4 utk IPv4, 6 utk IPv6, atau None jika bukan IP valid."""
    try:
        socket.inet_pton(socket.AF_INET, addr)
        return 4
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, addr)
        return 6
    except OSError:
        return None


def build_records(ips, qtype: int, ttl: int = 300):
    """
    Bangun byte answer untuk daftar IP sesuai tipe query.
    qtype 1 (A) -> hanya IPv4; qtype 28 (AAAA) -> hanya IPv6.
    Kembalikan (answers_bytes, count).
    """
    answers = b""
    count = 0
    for ip in ips:
        ver = ip_version(ip)
        if qtype == 1 and ver == 4:
            answers += (
                b"\xc0\x0c" + struct.pack(">HHI", 1, 1, ttl)
                + struct.pack(">H", 4) + socket.inet_aton(ip)
            )
            count += 1
        elif qtype == 28 and ver == 6:
            answers += (
                b"\xc0\x0c" + struct.pack(">HHI", 28, 1, ttl)
                + struct.pack(">H", 16) + socket.inet_pton(socket.AF_INET6, ip)
            )
            count += 1
    return answers, count


# ---------------------------------------------------------------------------
# Custom DNS records (prioritas tertinggi)
# ---------------------------------------------------------------------------
class CustomRecords:
    """Menyimpan override domain -> IP (exact & wildcard)."""

    def __init__(self):
        self.exact = {}      # domain -> list[ip]
        self.wildcard = {}   # base domain (tanpa '*.') -> list[ip]

    def add(self, pattern: str, ip: str):
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            self.wildcard.setdefault(pattern[2:], []).append(ip)
        else:
            self.exact.setdefault(pattern, []).append(ip)

    def lookup(self, qname: str):
        """Kembalikan list IP bila domain dikuasai custom DNS, atau None."""
        name = qname.lower().rstrip(".")
        if name in self.exact:
            return self.exact[name]
        # wildcard: cocokkan domain induk (subdomain saja, bukan apex)
        parts = name.split(".")
        for i in range(1, len(parts)):
            base = ".".join(parts[i:])
            if base in self.wildcard:
                return self.wildcard[base]
        return None

    def __len__(self):
        return len(self.exact) + len(self.wildcard)


# ---------------------------------------------------------------------------
# Cache sederhana berbasis waktu
# ---------------------------------------------------------------------------
class DNSCache:
    def __init__(self, ttl: int):
        self.ttl = ttl
        self._data = {}  # key -> (expiry, payload_tanpa_id)
        self._lock = threading.Lock()

    def get(self, key):
        if self.ttl <= 0:
            return None
        with self._lock:
            item = self._data.get(key)
            if not item:
                return None
            expiry, payload = item
            if time.time() >= expiry:
                self._data.pop(key, None)
                return None
            return payload

    def put(self, key, payload):
        if self.ttl <= 0:
            return
        with self._lock:
            self._data[key] = (time.time() + self.ttl, payload)


# ---------------------------------------------------------------------------
# Server DNS
# ---------------------------------------------------------------------------
class DNSServer:
    def __init__(self, listen, port, upstream, logfile, cache_ttl,
                 blocklist, custom, sinkhole_ip):
        self.listen = listen
        self.port = port
        self.upstream = (upstream, 53)
        self.cache = DNSCache(cache_ttl)
        self.blocklist = blocklist            # set domain
        self.custom = custom                  # CustomRecords (prioritas tertinggi)
        self.sinkhole_ip = sinkhole_ip
        self.logfile = open(logfile, "a", encoding="utf-8") if logfile else None
        self.log_lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=32)
        self.sock = None

    # ---- logging ----
    def log(self, client_ip, qname, qtype, action):
        ts = datetime.datetime.now()
        tname = QTYPE_NAMES.get(qtype, str(qtype))
        line = f"{ts:%Y-%m-%d %H:%M:%S}  {client_ip:<15}  {tname:<5}  {action:<8}  {qname}"
        print(line)
        if self.logfile:
            with self.log_lock:
                self.logfile.write(line + "\n")
                self.logfile.flush()

    # ---- penanganan domain blok/hosts ----
    def is_blocked(self, qname: str) -> bool:
        name = qname.lower().rstrip(".")
        if name in self.blocklist:
            return True
        # cocokkan juga subdomain (mis. ads.example.com kena blok example.com)
        parts = name.split(".")
        for i in range(len(parts)):
            if ".".join(parts[i:]) in self.blocklist:
                return True
        return False

    # ---- forward ke upstream ----
    def forward(self, data: bytes) -> bytes:
        for _ in range(2):  # 1x retry bila timeout
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(3.0)
                    up.sendto(data, self.upstream)
                    resp, _ = up.recvfrom(4096)
                    return resp
            except socket.timeout:
                continue
            except Exception:
                break
        return b""

    # ---- penanganan tiap query ----
    def handle(self, data: bytes, addr):
        client_ip = addr[0]
        try:
            q = parse_query(data)
        except Exception:
            return  # paket rusak, abaikan

        qname = q["qname"]
        qtype = q["qtype"]

        # 1) CUSTOM DNS — prioritas tertinggi (menang atas blocklist/cache/upstream)
        custom_ips = self.custom.lookup(qname)
        if custom_ips is not None:
            answers, count = build_records(custom_ips, qtype)
            if count > 0:
                resp = build_response(q, rcode=0, answers=answers, ancount=count)
                self.log(client_ip, qname, qtype, "CUSTOM")
            else:
                # Domain dikuasai custom DNS tetapi tidak ada record utk tipe ini
                # (mis. query AAAA padahal hanya ada IPv4). Balas NOERROR kosong
                # supaya authoritative & tidak bocor ke upstream.
                resp = build_response(q, rcode=0, ancount=0)
                self.log(client_ip, qname, qtype, "CUSTOM0")
            self.sock.sendto(resp, addr)
            return

        # 2) Blokir domain
        if self.is_blocked(qname):
            if qtype == 1:  # A -> arahkan ke sinkhole IP
                answer = build_a_answer(self.sinkhole_ip)
                resp = build_response(q, rcode=0, answers=answer, ancount=1)
            else:           # tipe lain -> NOERROR tanpa jawaban
                resp = build_response(q, rcode=0, ancount=0)
            self.sock.sendto(resp, addr)
            self.log(client_ip, qname, qtype, "BLOCK")
            return

        # 3) Cache
        cache_key = (qname.lower().rstrip("."), qtype, q["qclass"])
        cached = self.cache.get(cache_key)
        if cached is not None:
            resp = struct.pack(">H", q["id"]) + cached  # ganti transaction ID
            self.sock.sendto(resp, addr)
            self.log(client_ip, qname, qtype, "CACHE")
            return

        # 4) Forward ke upstream
        resp = self.forward(data)
        if not resp:
            err = build_response(q, rcode=2)  # SERVFAIL
            self.sock.sendto(err, addr)
            self.log(client_ip, qname, qtype, "SERVFAIL")
            return

        self.sock.sendto(resp, addr)
        self.cache.put(cache_key, resp[2:])  # simpan tanpa transaction ID
        self.log(client_ip, qname, qtype, "FORWARD")

    # ---- loop utama ----
    def serve_forever(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.bind((self.listen, self.port))
        except PermissionError:
            print(f"ERROR: tidak bisa bind ke port {self.port}. Jalankan sebagai Administrator.")
            sys.exit(1)
        except OSError as e:
            print(f"ERROR: gagal bind {self.listen}:{self.port} -> {e}")
            print("       Port mungkin sudah dipakai (mis. DNS-proxy Windows ICS).")
            print("       Coba --listen <IP-hotspot> atau --port 5353.")
            sys.exit(1)

        print("=== DNS Server untuk Client Hotspot ===")
        print(f"  Listen    : {self.listen}:{self.port}")
        print(f"  Upstream  : {self.upstream[0]}")
        print(f"  Cache TTL : {self.cache.ttl}s")
        print(f"  Custom DNS: {len(self.custom)} aturan (prioritas tertinggi)")
        print(f"  Blocklist : {len(self.blocklist)} domain")
        print("  Tekan Ctrl+C untuk berhenti.\n")

        try:
            while True:
                try:
                    data, addr = self.sock.recvfrom(4096)
                except OSError:
                    break
                self.pool.submit(self.handle, data, addr)
        except KeyboardInterrupt:
            pass
        finally:
            self.pool.shutdown(wait=False)
            self.sock.close()
            if self.logfile:
                self.logfile.close()
            print("\nDNS server dihentikan.")


# ---------------------------------------------------------------------------
# Loader file konfigurasi
# ---------------------------------------------------------------------------
def load_blocklist(path):
    domains = set()
    if not path:
        return domains
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # dukung format hosts (0.0.0.0 domain) atau domain saja
                parts = line.split()
                domain = parts[-1].lower().rstrip(".")
                if domain:
                    domains.add(domain)
    except FileNotFoundError:
        print(f"PERINGATAN: blocklist '{path}' tidak ditemukan, dilewati.")
    return domains


def load_custom(paths):
    """
    Muat aturan custom DNS dari satu/lebih file.
    Tiap baris: "domain IP" atau "IP domain" (urutan terdeteksi otomatis).
    Domain boleh memakai wildcard '*.domain'. Banyak baris = banyak IP/domain.
    """
    records = CustomRecords()
    for path in paths or []:
        try:
            with open(path, "r", encoding="utf-8") as f:
                for lineno, raw in enumerate(f, 1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) < 2:
                        print(f"PERINGATAN: {path}:{lineno} format salah, dilewati: {line!r}")
                        continue
                    a, b = parts[0], parts[1]
                    # Deteksi mana token IP dan mana domain (urutan bebas)
                    if ip_version(a):
                        ip, domain = a, b
                    elif ip_version(b):
                        domain, ip = a, b
                    else:
                        print(f"PERINGATAN: {path}:{lineno} tidak ada IP valid, dilewati: {line!r}")
                        continue
                    records.add(domain, ip)
        except FileNotFoundError:
            print(f"PERINGATAN: file custom DNS '{path}' tidak ditemukan, dilewati.")
    return records


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Server DNS (forwarding resolver) untuk client hotspot."
    )
    parser.add_argument("--listen", default="0.0.0.0", help="IP untuk bind (default semua interface)")
    parser.add_argument("--port", type=int, default=53, help="Port DNS (default 53)")
    parser.add_argument("--upstream", default="8.8.8.8", help="DNS upstream (default 8.8.8.8)")
    parser.add_argument("--logfile", default="dns_queries.log", help="File log query")
    parser.add_argument("--cache-ttl", type=int, default=300, help="Detik cache (0 = nonaktif)")
    parser.add_argument("--blocklist", default=None, help="File daftar domain yang diblokir")
    parser.add_argument(
        "--custom", "--hosts", dest="custom", action="append", default=None,
        help="File custom DNS (domain IP / IP domain). Bisa dipakai berkali-kali.",
    )
    parser.add_argument("--sinkhole", default="0.0.0.0", help="IP balasan untuk domain diblokir")
    args = parser.parse_args()

    server = DNSServer(
        listen=args.listen,
        port=args.port,
        upstream=args.upstream,
        logfile=args.logfile,
        cache_ttl=args.cache_ttl,
        blocklist=load_blocklist(args.blocklist),
        custom=load_custom(args.custom),
        sinkhole_ip=args.sinkhole,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
