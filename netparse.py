"""
netparse.py
===========
Parser jaringan murni (tanpa dependency eksternal / tanpa scapy) yang dipakai
bersama oleh monitor.py dan capture.py:

  * ip_in_subnet         - cek IP dalam subnet IPv4
  * extract_sni          - hostname dari TLS ClientHello (HTTPS)
  * extract_http         - (method, host, path) dari request HTTP
  * extract_http_response- (status, reason, content_type, content_length) dari
                           response HTTP
  * QTYPE_NAMES          - peta tipe query DNS -> nama

Semua fungsi defensif: mengembalikan None bila data tidak cocok/rusak, sehingga
aman dipanggil pada paket sembarang.
"""

QTYPE_NAMES = {
    1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT",
    2: "NS", 12: "PTR", 33: "SRV", 6: "SOA", 257: "CAA",
}

HTTP_METHODS = (
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
)


def ip_in_subnet(ip: str, network: str, prefix: int) -> bool:
    """Cek apakah `ip` berada dalam subnet network/prefix (IPv4 sederhana)."""
    def to_int(addr):
        parts = addr.split(".")
        if len(parts) != 4:
            return None
        try:
            return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
        except ValueError:
            return None

    ip_i, net_i = to_int(ip), to_int(network)
    if ip_i is None or net_i is None:
        return False
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (ip_i & mask) == (net_i & mask)


def extract_sni(payload: bytes):
    """Ambil hostname (SNI) dari TLS ClientHello. Return str atau None."""
    try:
        if len(payload) < 5 or payload[0] != 0x16:  # 0x16 = handshake
            return None
        idx = 5  # lewati TLS record header
        if payload[idx] != 0x01:  # 0x01 = ClientHello
            return None
        idx += 4          # handshake type(1) + length(3)
        idx += 2          # client version
        idx += 32         # random
        sid_len = payload[idx]
        idx += 1 + sid_len
        cs_len = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2 + cs_len
        comp_len = payload[idx]
        idx += 1 + comp_len
        ext_total = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2
        end = min(idx + ext_total, len(payload))
        while idx + 4 <= end:
            ext_type = int.from_bytes(payload[idx:idx + 2], "big")
            ext_len = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if ext_type == 0x0000:  # extension server_name
                p = idx + 2          # lewati server_name_list length
                p += 1               # name type
                name_len = int.from_bytes(payload[p:p + 2], "big")
                p += 2
                return payload[p:p + name_len].decode("utf-8", "ignore")
            idx += ext_len
        return None
    except Exception:
        return None


def extract_http(payload: bytes):
    """Ambil (method, host, path) dari request HTTP plaintext. Return tuple/None."""
    try:
        text = payload.decode("latin-1", "ignore")
        first_line = text.split("\r\n", 1)[0]
        parts = first_line.split(" ")
        if len(parts) < 3 or parts[0] not in HTTP_METHODS:
            return None
        method, path = parts[0], parts[1]
        host = ""
        for line in text.split("\r\n")[1:]:
            if line == "":
                break
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        return method, host, path
    except Exception:
        return None


def extract_http_response(payload: bytes):
    """
    Ambil (status, reason, content_type, content_length) dari response HTTP
    plaintext (paket yang diawali 'HTTP/1.x ...'). Return tuple/None.
    """
    try:
        text = payload.decode("latin-1", "ignore")
        first_line = text.split("\r\n", 1)[0]
        if not first_line.startswith("HTTP/"):
            return None
        parts = first_line.split(" ", 2)
        if len(parts) < 2:
            return None
        status = parts[1]
        reason = parts[2] if len(parts) > 2 else ""
        ctype, clen = "", ""
        for line in text.split("\r\n")[1:]:
            if line == "":
                break
            low = line.lower()
            if low.startswith("content-type:"):
                ctype = line.split(":", 1)[1].strip()
            elif low.startswith("content-length:"):
                clen = line.split(":", 1)[1].strip()
        return status, reason, ctype, clen
    except Exception:
        return None
