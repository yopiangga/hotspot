"""
hotspot_netsh.py
================
Alternatif / fallback membuat hotspot di Windows menggunakan perintah bawaan
"netsh wlan hostednetwork". Dipakai bila method Mobile Hotspot (hotspot.py)
tidak tersedia di PC kamu.

CATATAN PENTING
---------------
* "Hosted Network" sudah deprecated di banyak driver WiFi modern. Kalau muncul
  pesan "The hosted network couldn't be started", berarti adapter/driver kamu
  tidak mendukungnya -> gunakan hotspot.py (Mobile Hotspot API).
* Agar client mendapat INTERNET, kamu perlu mengaktifkan "Internet Connection
  Sharing (ICS)" secara manual:
      1. Buka:  ncpa.cpl  (Network Connections)
      2. Klik kanan adapter yang TERHUBUNG internet -> Properties -> tab Sharing
      3. Centang "Allow other network users to connect through this computer's
         Internet connection", lalu pilih adapter virtual hotspot (mis.
         "Local Area Connection* X") sebagai Home networking connection.
  Tanpa langkah ini client tetap bisa connect ke WiFi tapi tidak dapat internet.

PEMAKAIAN (jalankan sebagai Administrator)
------------------------------------------
    python hotspot_netsh.py start --ssid "HotspotSaya" --password "Rahasia123"
    python hotspot_netsh.py status
    python hotspot_netsh.py stop
"""

import argparse
import ctypes
import subprocess
import sys


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_netsh(args):
    """Jalankan perintah netsh dan kembalikan (returncode, output)."""
    proc = subprocess.run(
        ["netsh"] + args,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def start_hotspot(ssid: str, password: str):
    # 1. Konfigurasi hosted network
    code, out = run_netsh(
        [
            "wlan",
            "set",
            "hostednetwork",
            "mode=allow",
            f"ssid={ssid}",
            f"key={password}",
        ]
    )
    print(out)
    if code != 0:
        print("GAGAL mengatur hosted network.")
        sys.exit(1)

    # 2. Nyalakan
    code, out = run_netsh(["wlan", "start", "hostednetwork"])
    print(out)
    if code != 0 or "couldn't be started" in out.lower():
        print(
            "\nGAGAL menyalakan hosted network.\n"
            "Driver WiFi kamu kemungkinan tidak mendukung fitur ini.\n"
            "Pakai 'hotspot.py' (Mobile Hotspot API) sebagai gantinya."
        )
        sys.exit(1)

    print(f"\nBERHASIL: Hotspot '{ssid}' menyala.")
    print(f"  Password : {password}")
    print(
        "\nPENTING: Aktifkan Internet Connection Sharing (ICS) agar client\n"
        "dapat internet. Lihat petunjuk di bagian atas file ini."
    )


def stop_hotspot():
    code, out = run_netsh(["wlan", "stop", "hostednetwork"])
    print(out)
    if code == 0:
        print("BERHASIL: Hotspot dimatikan.")
    else:
        print("GAGAL mematikan hotspot.")
        sys.exit(1)


def show_status():
    _code, out = run_netsh(["wlan", "show", "hostednetwork"])
    print(out)


def main():
    if not sys.platform.startswith("win"):
        print("ERROR: Script ini hanya berjalan di Windows.")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        description="Hotspot via netsh hostednetwork (fallback)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Nyalakan hotspot")
    p_start.add_argument("--ssid", default="HotspotPy", help="Nama WiFi (SSID)")
    p_start.add_argument(
        "--password", default="hotspot12345", help="Password WiFi (min 8 karakter)"
    )
    sub.add_parser("stop", help="Matikan hotspot")
    sub.add_parser("status", help="Lihat status hotspot")

    args = parser.parse_args()

    if args.command in ("start", "stop") and not is_admin():
        print("ERROR: Perintah ini butuh hak Administrator (Run as administrator).")
        sys.exit(1)

    if args.command == "start":
        if len(args.password) < 8:
            print("ERROR: Password minimal 8 karakter.")
            sys.exit(1)
        start_hotspot(args.ssid, args.password)
    elif args.command == "stop":
        stop_hotspot()
    elif args.command == "status":
        show_status()


if __name__ == "__main__":
    main()
