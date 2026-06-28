# Hotspot Windows dengan Python

Membuat **WiFi Hotspot** di Windows 10/11 lewat Python. Hotspot otomatis
membagikan koneksi internet PC (WiFi / LAN) sehingga bisa langsung dipakai
oleh perangkat client (HP, laptop lain, dll).

## File

| File                 | Cara kerja | Keterangan |
|----------------------|------------|------------|
| `hotspot.py`         | **Mobile Hotspot API** (WinRT) | **Direkomendasikan.** Modern, internet sharing otomatis. |
| `hotspot_netsh.py`   | `netsh wlan hostednetwork` | Fallback untuk PC lama. Internet sharing (ICS) harus manual. |
| `monitor.py`         | Sniffer pasif (scapy) | Memantau situs/domain yang dibuka client (metadata: DNS / SNI / HTTP). |
| `dns_server.py`      | DNS resolver sendiri (stdlib) | Server DNS untuk client: **custom DNS prioritas**, logging, cache, blokir domain. |
| `capture.py`         | Packet capture (scapy) | Rekam paket **request & response** ke `.pcap` (Wireshark) + log HTTP terbaca. |
| `netparse.py`        | Modul bersama (stdlib) | Parser DNS/SNI/HTTP yang dipakai `monitor.py` & `capture.py`. |

## Persyaratan

- Windows 10 atau 11
- Adapter WiFi yang mendukung hotspot
- PC sudah terhubung internet (WiFi atau kabel LAN)
- Jalankan terminal **sebagai Administrator**

## Instalasi

```bat
pip install -r requirements.txt
```

> `hotspot_netsh.py` tidak butuh dependency apa pun.

## Cara pakai (rekomendasi: `hotspot.py`)

Buka **Command Prompt / PowerShell sebagai Administrator**, lalu:

```bat
:: Nyalakan hotspot
python hotspot.py start --ssid "HotspotSaya" --password "Rahasia123"

:: Lihat status + jumlah client terhubung
python hotspot.py status

:: Matikan hotspot
python hotspot.py stop
```

Setelah aktif, di perangkat client cukup connect ke WiFi dengan SSID & password
di atas — langsung dapat internet.

## Cara pakai fallback (`hotspot_netsh.py`)

```bat
python hotspot_netsh.py start --ssid "HotspotSaya" --password "Rahasia123"
python hotspot_netsh.py status
python hotspot_netsh.py stop
```

Untuk versi ini, internet ke client **tidak otomatis**. Aktifkan
*Internet Connection Sharing*:

1. Jalankan `ncpa.cpl`
2. Klik kanan adapter yang terhubung internet → **Properties** → tab **Sharing**
3. Centang *Allow other network users to connect...* dan pilih adapter virtual
   hotspot sebagai *Home networking connection*.

## Memantau aktivitas client (`monitor.py`)

Setelah hotspot menyala, kamu bisa melihat **situs/domain apa yang dibuka
client**. `monitor.py` membaca **metadata** lalu lintas saja — query DNS,
hostname HTTPS (TLS SNI), dan Host HTTP — **tanpa** mendekripsi isi traffic.
Ini sama seperti fitur "lihat perangkat & situs" pada router rumah / Pi-hole.

### Syarat tambahan

- Install **Npcap**: https://npcap.com (centang *WinPcap API compatible*).
- `pip install scapy`
- Jalankan sebagai Administrator.

### Cara pakai

```bat
:: 1. Lihat daftar interface, cari yang IP-nya 192.168.137.1 (interface hotspot)
python monitor.py --list

:: 2. Mulai memantau (default filter subnet hotspot Windows 192.168.137.0/24)
python monitor.py

:: atau tentukan interface & file log
python monitor.py --iface "Local Area Connection* 2" --logfile traffic.log
```

Contoh output:

```
[+] Client baru terdeteksi: 192.168.137.45
2026-06-28 14:02:11  192.168.137.45   DNS    youtube.com
2026-06-28 14:02:11  192.168.137.45   HTTPS  www.youtube.com
2026-06-28 14:03:50  192.168.137.45   HTTP   GET example.com/index.html
```

Semua log juga tersimpan ke file (`hotspot_traffic.log` secara default).

### ⚠️ Etika & legal

Gunakan **hanya** pada jaringan milik/operasimu sendiri dan untuk tujuan sah
(monitoring jaringan rumah/lab/riset). Sebaiknya beri tahu pengguna bahwa
jaringan dipantau. Memantau traffic orang lain tanpa izin dapat melanggar
hukum & privasi.

## DNS server sendiri (`dns_server.py`)

Menjalankan **resolver DNS sendiri** di host hotspot. Semua query DNS client
diteruskan ke upstream (mis. `8.8.8.8`) lalu dijawab, sambil:

- **Custom DNS (prioritas tertinggi)** → paksa domain ke IP yang kamu mau,
  mis. `a.com → 192.168.0.1`. Dicek paling awal sehingga **mengalahkan
  blocklist, cache, dan upstream**. Mendukung IPv4 (A), IPv6 (AAAA), banyak IP,
  dan wildcard `*.domain`. Authoritative — domain custom tidak bocor ke upstream.
- **Mencatat** tiap query (IP client + domain + tipe) — logging paling akurat.
- **Cache** jawaban supaya cepat & hemat bandwidth.
- **Blokir** domain dari blocklist (mirip Pi-hole) → balas `0.0.0.0`/NXDOMAIN.

**Urutan prioritas:** `CUSTOM DNS → BLOCKLIST → CACHE → UPSTREAM`

Hanya pakai **standard library** Python — tidak perlu `pip install` apa pun.

### Custom DNS

Buat file (lihat contoh [`custom_dns.example.txt`](custom_dns.example.txt)),
satu aturan per baris. Urutan token bebas (`domain IP` atau `IP domain`):

```
a.com            192.168.0.1     # domain -> IP (A record)
192.168.137.50   printer.lokal   # urutan boleh dibalik
*.intranet.lokal 192.168.137.10  # wildcard: semua subdomain ikut
ipv6test.lokal   fd00::1         # IPv6 (AAAA)
multi.lokal      10.0.0.1        # banyak IP: tulis beberapa baris
multi.lokal      10.0.0.2
```

### Cara pakai (jalankan sebagai Administrator agar bisa bind port 53)

```bat
:: paling sederhana
python dns_server.py

:: dengan custom DNS + blocklist + log
python dns_server.py --upstream 1.1.1.1 --logfile dns.log ^
    --custom custom_dns.example.txt --blocklist blocklist.example.txt

:: kalau port 53 bentrok dengan DNS-proxy Windows ICS, bind ke IP hotspot
python dns_server.py --listen 192.168.137.1
```

Contoh output:

```
2026-06-28 16:52:19  192.168.137.45   A      CUSTOM    a.com
2026-06-28 16:52:19  192.168.137.45   A      FORWARD   google.com
2026-06-28 16:52:19  192.168.137.45   A      CACHE     google.com
2026-06-28 16:52:19  192.168.137.45   A      BLOCK     ads.example.com
```

### Agar client memakai DNS ini

Client harus diarahkan ke server ini. Cara termudah: di perangkat client,
**set DNS manual** ke IP gateway hotspot (default Windows = `192.168.137.1`).

> Catatan: Windows ICS sudah menjalankan DNS-proxy di `192.168.137.1:53`. Bila
> port 53 bentrok, jalankan dengan `--listen 192.168.137.1` (bind khusus IP
> hotspot) atau `--port 5353` untuk uji coba.

File contoh: [`custom_dns.example.txt`](custom_dns.example.txt) dan
[`blocklist.example.txt`](blocklist.example.txt).

> Logging DNS mengungkap domain yang dikunjungi client — gunakan hanya pada
> jaringanmu sendiri dan beri tahu penggunanya.

## Rekam paket request & response (`capture.py`)

Untuk **akuntabilitas / mencegah penyalahgunaan**, `capture.py` merekam paket
**request dan response** (dua arah) dari client. Dua keluaran:

1. **File `.pcap`** — semua paket tersimpan utuh, bisa dibuka di **Wireshark**.
   File **dirotasi** otomatis per ukuran dan jumlahnya dibatasi (ring-buffer)
   supaya disk tidak penuh.
2. **Log teks** — ringkasan yang **terbaca**: HTTP request (metode/host/path),
   HTTP response (status/content-type), DNS (domain), HTTPS (hostname/SNI).

> **Tanpa dekripsi TLS.** Isi HTTPS tetap terenkripsi di `.pcap`; hanya metadata
> (domain/SNI) yang terbaca. Tujuannya merekam untuk bukti, bukan membobol
> enkripsi.

### Syarat: sama seperti `monitor.py` (Npcap + `pip install scapy` + Administrator).

### Cara pakai

```bat
:: cari interface hotspot
python capture.py --list

:: rekam ke folder .\captures (rotasi 50MB, simpan 20 file terakhir)
python capture.py

:: atur interface, ukuran rotasi, jumlah file
python capture.py --iface "Local Area Connection* 2" --rotate-size 100 --max-files 10

:: rekam hanya satu client
python capture.py --client 192.168.137.45

:: hanya log teks terbaca, tanpa file .pcap
python capture.py --no-pcap
```

Contoh log teks:

```
17:33:01 REQ  192.168.137.45 -> 8.8.8.8        DNS   example.com
17:33:01 REQ  192.168.137.45 -> 93.184.216.34  HTTP  GET example.com/
17:33:01 RESP 93.184.216.34  -> 192.168.137.45  HTTP  200 OK [text/html]
17:33:02 REQ  192.168.137.45 -> 142.250.x.x     HTTPS www.google.com
```

### ⚠️ Etika, keamanan & legal

- Gunakan **hanya** di jaringanmu sendiri & untuk tujuan sah.
- File `.pcap` bisa memuat data sensitif (form HTTP plaintext) — **simpan aman**,
  batasi akses, hapus sesuai kebijakan retensi.
- Sebaiknya **beri tahu** pengguna jaringan bahwa traffic direkam.

## Troubleshooting

- **"The hosted network couldn't be started"** → driver WiFi tidak mendukung
  hosted network. Gunakan `hotspot.py`.
- **"Tidak ada koneksi internet aktif"** → pastikan PC online dulu sebelum
  menyalakan hotspot.
- **Butuh Administrator** → klik kanan terminal → *Run as administrator*.
- **Mobile hotspot tidak muncul di Settings** → adapter WiFi-mu tidak mendukung
  fitur hotspot bawaan Windows.
```
