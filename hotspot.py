"""
hotspot.py
==========
Membuat WiFi Hotspot (Mobile Hotspot) di Windows 10/11 menggunakan Python.

Hotspot ini otomatis MEMBAGIKAN koneksi internet yang sedang aktif di PC
(WiFi / LAN / modem) sehingga bisa langsung dipakai oleh perangkat client.

Pendekatan utama: Windows Runtime (WinRT) "Mobile Hotspot" API
    -> NetworkOperatorTetheringManager
Cara ini lebih modern & stabil dibanding "netsh wlan hostednetwork" (yang
sudah deprecated di banyak driver WiFi baru). Internet sharing diatur otomatis
oleh Windows, jadi tidak perlu setting ICS manual.

PERSYARATAN
-----------
1. Windows 10 / 11
2. Adapter WiFi yang mendukung Mobile Hotspot (cek di Settings > Network &
   Internet > Mobile hotspot — kalau menu itu ada, berarti didukung).
3. PC harus punya koneksi internet aktif (WiFi atau kabel LAN).
4. Jalankan sebagai Administrator.
5. Install dependency:
        pip install winsdk

PEMAKAIAN
---------
    # Nyalakan hotspot (SSID & password default di bawah, atau lewat argumen)
    python hotspot.py start --ssid "HotspotSaya" --password "Rahasia123"

    # Lihat status hotspot
    python hotspot.py status

    # Matikan hotspot
    python hotspot.py stop
"""

import argparse
import asyncio
import ctypes
import sys


# ---------------------------------------------------------------------------
# Util
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    """True jika script dijalankan dengan hak Administrator."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def require_windows():
    if not sys.platform.startswith("win"):
        print("ERROR: Script ini hanya bisa berjalan di Windows.")
        sys.exit(1)


def import_winrt():
    """Import modul WinRT yang dibutuhkan, dengan pesan yang jelas bila gagal."""
    try:
        from winsdk.windows.networking.connectivity import NetworkInformation
        from winsdk.windows.networking.networkoperators import (
            NetworkOperatorTetheringManager,
            TetheringOperationStatus,
            TetheringOperationalState,
        )
    except ImportError:
        print(
            "ERROR: package 'winsdk' belum terpasang.\n"
            "       Install dulu dengan perintah:\n\n"
            "           pip install winsdk\n"
        )
        sys.exit(1)
    return (
        NetworkInformation,
        NetworkOperatorTetheringManager,
        TetheringOperationStatus,
        TetheringOperationalState,
    )


def get_tethering_manager():
    """
    Ambil NetworkOperatorTetheringManager berdasarkan koneksi internet aktif.
    Manager inilah yang akan membagikan internet ke client.
    """
    (
        NetworkInformation,
        NetworkOperatorTetheringManager,
        _status,
        _state,
    ) = import_winrt()

    profile = NetworkInformation.get_internet_connection_profile()
    if profile is None:
        print(
            "ERROR: Tidak ada koneksi internet aktif yang terdeteksi.\n"
            "       Pastikan PC sudah terhubung internet (WiFi/LAN) sebelum\n"
            "       menyalakan hotspot."
        )
        sys.exit(1)

    manager = NetworkOperatorTetheringManager.create_from_connection_profile(profile)
    return manager


# ---------------------------------------------------------------------------
# Aksi
# ---------------------------------------------------------------------------
async def start_hotspot(ssid: str, password: str):
    (
        _ni,
        _mgr_cls,
        TetheringOperationStatus,
        TetheringOperationalState,
    ) = import_winrt()

    manager = get_tethering_manager()

    # Atur SSID & password
    config = manager.get_current_access_point_configuration()
    config.ssid = ssid
    config.passphrase = password
    await manager.configure_access_point_async(config)

    # Sudah menyala?
    if manager.tethering_operational_state == TetheringOperationalState.ON:
        print(f"Hotspot sudah menyala (SSID: {config.ssid}).")
        _print_client_info(manager)
        return

    print(f"Menyalakan hotspot '{ssid}' ...")
    result = await manager.start_tethering_async()

    if result.status == TetheringOperationStatus.SUCCESS:
        print("BERHASIL: Hotspot aktif dan terhubung ke internet.")
        print(f"  SSID     : {ssid}")
        print(f"  Password : {password}")
        print("  Perangkat client sekarang bisa connect ke WiFi di atas.")
        _print_client_info(manager)
    else:
        print(f"GAGAL menyalakan hotspot. Status: {result.status}")
        if getattr(result, "additional_error_message", None):
            print(f"  Detail: {result.additional_error_message}")
        sys.exit(1)


async def stop_hotspot():
    (
        _ni,
        _mgr_cls,
        TetheringOperationStatus,
        TetheringOperationalState,
    ) = import_winrt()

    manager = get_tethering_manager()

    if manager.tethering_operational_state == TetheringOperationalState.OFF:
        print("Hotspot memang sedang mati.")
        return

    print("Mematikan hotspot ...")
    result = await manager.stop_tethering_async()
    if result.status == TetheringOperationStatus.SUCCESS:
        print("BERHASIL: Hotspot dimatikan.")
    else:
        print(f"GAGAL mematikan hotspot. Status: {result.status}")
        sys.exit(1)


def show_status():
    (
        _ni,
        _mgr_cls,
        _status,
        TetheringOperationalState,
    ) = import_winrt()

    manager = get_tethering_manager()
    state = manager.tethering_operational_state
    config = manager.get_current_access_point_configuration()

    state_label = {
        TetheringOperationalState.ON: "MENYALA",
        TetheringOperationalState.OFF: "MATI",
        TetheringOperationalState.IN_TRANSITION: "SEDANG BERUBAH",
        TetheringOperationalState.UNKNOWN: "TIDAK DIKETAHUI",
    }.get(state, str(state))

    print("=== Status Hotspot ===")
    print(f"  Status   : {state_label}")
    print(f"  SSID     : {config.ssid}")
    print(f"  Maks client : {manager.max_client_count}")
    if state == TetheringOperationalState.ON:
        _print_client_info(manager)


def _print_client_info(manager):
    """Tampilkan jumlah client yang sedang terhubung (bila tersedia)."""
    try:
        clients = manager.get_tethering_client_count()
        print(f"  Client terhubung: {clients} / {manager.max_client_count}")
    except Exception:
        # Sebagian versi Windows tidak mengekspos info ini.
        pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    require_windows()

    parser = argparse.ArgumentParser(
        description="Membuat WiFi Hotspot ber-internet di Windows 10/11."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Nyalakan hotspot")
    p_start.add_argument("--ssid", default="HotspotPy", help="Nama WiFi (SSID)")
    p_start.add_argument(
        "--password",
        default="hotspot12345",
        help="Password WiFi (minimal 8 karakter)",
    )

    sub.add_parser("stop", help="Matikan hotspot")
    sub.add_parser("status", help="Lihat status hotspot")

    args = parser.parse_args()

    # Menyalakan/mematikan hotspot butuh hak Administrator.
    if args.command in ("start", "stop") and not is_admin():
        print(
            "ERROR: Perintah ini butuh hak Administrator.\n"
            "       Klik kanan Command Prompt / PowerShell > 'Run as administrator',\n"
            "       lalu jalankan ulang script ini."
        )
        sys.exit(1)

    if args.command == "start":
        if len(args.password) < 8:
            print("ERROR: Password minimal 8 karakter.")
            sys.exit(1)
        asyncio.run(start_hotspot(args.ssid, args.password))
    elif args.command == "stop":
        asyncio.run(stop_hotspot())
    elif args.command == "status":
        show_status()


if __name__ == "__main__":
    main()
