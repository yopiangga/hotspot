# Cara Menjalankan Hotspot

Panduan langkah demi langkah menjalankan project ini.

> ⚠️ **Khusus Windows 10/11.** Project ini memakai `netsh`, Mobile Hotspot API
> (WinRT/`winsdk`), dan Internet Connection Sharing Windows (gateway
> `192.168.137.1`). **Tidak bisa dijalankan di macOS / Linux.** Harus di PC
> Windows dengan adapter WiFi yang mendukung hotspot.

---

## Persyaratan

- Windows 10 atau 11
- Adapter WiFi yang mendukung hotspot
- PC sudah terhubung internet (WiFi atau kabel LAN)
- Python 3 terpasang
- Terminal dijalankan **sebagai Administrator**

---

## 1. Install dependency

Cukup sekali saja:

```bat
pip install -r requirements.txt
```

> `hotspot_netsh.py` dan `dns_server.py` tidak butuh dependency apa pun.

---

## 2. Buka terminal sebagai Administrator

Klik kanan **Command Prompt** atau **PowerShell** → **Run as administrator**.
Langkah ini **wajib**, kalau tidak hotspot gagal dinyalakan.

---

## 3. Nyalakan hotspot (rekomendasi: `hotspot.py`)

`hotspot.py` memakai Mobile Hotspot API — internet sharing **otomatis**.

```bat
:: Nyalakan hotspot
python hotspot.py start --ssid "HotspotSaya" --password "Rahasia123"

:: Lihat status + jumlah client terhubung
python hotspot.py status

:: Matikan hotspot
python hotspot.py stop
```

Setelah aktif, di perangkat client (HP/laptop lain) cukup connect ke WiFi
dengan SSID & password di atas — langsung dapat internet.

---

## 4. Alternatif fallback (`hotspot_netsh.py`)

Untuk PC lama. Tanpa dependency, tapi internet sharing **harus manual**.

```bat
python hotspot_netsh.py start --ssid "HotspotSaya" --password "Rahasia123"
python hotspot_netsh.py status
python hotspot_netsh.py stop
```

Aktifkan *Internet Connection Sharing* (ICS):

1. Jalankan `ncpa.cpl`
2. Klik kanan adapter yang terhubung internet → **Properties** → tab **Sharing**
3. Centang *Allow other network users to connect...* dan pilih adapter virtual
   hotspot sebagai *Home networking connection*.

---

## 5. (Opsional) Tool tambahan setelah hotspot menyala

| Tool | Fungsi | Syarat tambahan |
|------|--------|-----------------|
| `python monitor.py` | Pantau domain yang dibuka client (DNS/SNI/HTTP) | [Npcap](https://npcap.com) + `scapy` |
| `python dns_server.py` | DNS server sendiri (custom DNS, blokir domain, logging) | stdlib saja |
| `python capture.py` | Rekam paket request & response ke `.pcap` (Wireshark) | [Npcap](https://npcap.com) + `scapy` |

Cari interface hotspot dulu (yang IP-nya `192.168.137.1`):

```bat
python monitor.py --list
python capture.py --list
```

---

## Troubleshooting

| Masalah | Solusi |
|---------|--------|
| "The hosted network couldn't be started" | Driver WiFi tidak mendukung hosted network → gunakan `hotspot.py` |
| "Tidak ada koneksi internet aktif" | Pastikan PC online dulu sebelum menyalakan hotspot |
| Gagal / akses ditolak | Pastikan terminal dijalankan **sebagai Administrator** |
| Mobile hotspot tidak muncul di Settings | Adapter WiFi tidak mendukung fitur hotspot bawaan Windows |
| Port 53 bentrok (`dns_server.py`) | Jalankan `python dns_server.py --listen 192.168.137.1` |

---

## ⚠️ Etika & legal

Tool `monitor.py`, `dns_server.py`, dan `capture.py` mengungkap aktivitas
jaringan client. Gunakan **hanya** pada jaringan milik/operasimu sendiri untuk
tujuan sah (rumah/lab/riset), dan **beri tahu** pengguna bahwa jaringan
dipantau/direkam. Memantau traffic orang lain tanpa izin dapat melanggar hukum
& privasi.
