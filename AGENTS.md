# AGENTS.md — High-Speed Cross-Platform LAN File Transfer (Android & Linux)
> **STATUS: LOCKED ARCHITECTURE SPECIFICATION (v1.0)**
> Agen wajib mematuhi seluruh batasan arsitektur, performa, dan verifikasi di dokumen ini tanpa penyimpangan.

## 1. Project Overview & Core Architecture
Aplikasi transfer file peer-to-peer (P2P) berkecepatan tinggi melalui jaringan lokal (LAN / Wi-Fi 5 GHz / Wi-Fi Direct / Hotspot) tanpa ketergantungan server eksternal atau internet.
- **Service Discovery:** mDNS / DNS-SD (`_lanxfer._tcp.local.`).
- **Transport Layer:** Multi-stream TCP (1 kontrol stream + hingga 4 data stream paralel berbasis *file offset*) dengan framing protokol biner mentah ber-overhead rendah.
- **Security Layer:** TLS 1.3 (*self-signed certificate* dengan verifikasi fingerprint/pin via QR code atau PIN 6-digit saat *pairing* awal) + *TLS Session Resumption* untuk worker stream.

---

## 2. Directory Structure (Monorepo)
Agen wajib mematuhi pemisahan direktori berikut dan dilarang mencampur dependensi antar platform:

```text
/
├── AGENTS.md            # Panduan arsitektur & aturan agen (dokumen terkunci ini)
├── PROTOCOL.md          # Spesifikasi biner protokol & state machine (Single Source of Truth)
├── android/             # Proyek Android (100% Pure Kotlin, Gradle Kotlin DSL, Tanpa NDK)
│   ├── app/src/main/java/com/lanxfer/
│   │   ├── discovery/   # NsdManager (API 34+ callback & fallback), IPv4 priority, & 5 GHz Diagnostics
│   │   ├── network/     # Multi-stream Socket, Network.bindSocket, Conscrypt TLS 1.3, & Framing
│   │   ├── storage/     # Staging cacheDir, MediaStore (IS_PENDING), FileChannel, & Streaming Tar
│   │   ├── service/     # ForegroundService & WifiLock manager
│   │   └── ui/          # Jetpack Compose UI & ViewModels
└── linux/               # Proyek Linux Daemon & CLI/IPC (100% Rust)
    ├── Cargo.toml
    └── src/
        ├── discovery.rs # mdns-sd advertiser & browser (IPv4 priority)
        ├── server.rs    # Tokio async TCP + Rustls (Session Resumption) + Kernel Buffer Diagnostics
        ├── transfer.rs  # Parallel chunk reader/writer, Bounded Queue, & Segment Verifier
        ├── protocol.rs  # Parser & serializer biner sesuai PROTOCOL.md
        └── main.rs      # CLI entry point (serta opsi Unix Domain Socket untuk integrasi UI)

```

---

## 3. Tech Stack & Strict Constraints

### A. Sisi Android (100% Pure Kotlin — Tanpa NDK)

* **Bahasa & UI:** 100% Kotlin, Jetpack Compose, Material 3. Dilarang menulis kode Java baru atau menambahkan JNI/NDK C/C++/Rust.
* **Concurrency:** Kotlin Coroutines & `Flow` (`Dispatchers.IO` untuk seluruh operasi soket dan file I/O).
* **mDNS Discovery & IPv4 Priority:**
* Gunakan `NsdManager.registerServiceInfoCallback` pada Android 14+ (API 34+) dengan *fallback* `resolveService` pada API 26–33.
* Prioritaskan alamat **IPv4 (`Inet4Address`)** dari hasil resolusi host (gunakan IPv6 hanya jika IPv4 tidak tersedia) untuk menghindari *packet loss* multicast/link-local IPv6 pada router/hotspot Wi-Fi.
* Wajib memperoleh `WifiManager.MulticastLock` saat proses *discovery* aktif dan melepaskannya segera setelah selesai.


* **Network Interface Binding & Radio Locks:**
* Wajib mengikat (`network.bindSocket(socket)`) seluruh soket klien TCP/TLS ke objek `android.net.Network` dengan kapabilitas `NetworkCapabilities.TRANSPORT_WIFI` (dari `ConnectivityManager`) sebelum memanggil `connect()`, agar Android tidak mengarahkan koneksi LAN lokal ke Data Seluler saat Wi-Fi berstatus *"No Internet"*.
* Wajib memperoleh `WifiManager.WifiLock` (`WIFI_MODE_FULL_LOW_LATENCY`, API 29+) selama transfer aktif dan melepaskannya di blok `finally`.


* **File I/O (Scoped Storage & OEM Random-Write Bypass):**
* Dilarang melakukan iterasi baca/tulis menggunakan `DocumentFile` di dalam loop transfer.
* **File `<= 16 MB` atau mode `tar_stream`:** Tulis berurutan langsung ke `MediaStore.Downloads` dengan flag `MediaStore.MediaColumns.IS_PENDING = 1` selama penulisan, lalu ubah ke `0` setelah verifikasi selesai.
* **File Multi-Segmen `> 16 MB` (4 worker paralel):** Tulis sementara ke `context.cacheDir` (native ext4/f2fs tanpa hambatan FUSE/MediaStore OEM saat *random-offset write*), lalu salin/publikasikan ke `MediaStore.Downloads` (`IS_PENDING`) via `FileChannel.transferTo` setelah seluruh segmen terverifikasi, dan hapus file staging di `cacheDir`.


* **Crypto & Hashing:** Gunakan `SSLSocket` bawaan Android (Conscrypt/BoringSSL dengan akselerasi hardware ARMv8 AES & *TLS Session Resumption*) serta `MessageDigest.getInstance("SHA-256")`.
* **Background Execution:** Gunakan `ForegroundService` (`foregroundServiceType="dataSync|connectedDevice"`) selama transfer aktif berlangsung.

### B. Sisi Linux (100% Rust)

* **Bahasa:** **Rust** (edisi 2021+) sebagai bahasa utama untuk keamanan memori saat mem-parsing paket jaringan biner paralel.
* **Async Runtime:** `tokio` (full features).
* **Service Discovery:** Crate `mdns-sd` (pure Rust) dengan prioritas seleksi alamat IPv4.
* **TLS/Enkripsi:** `rustls` + `tokio-rustls` dengan prioritas cipher suite berakselerasi hardware (`TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256`) dan dukungan *TLS Session Resumption* (`ServerSessionMemoryCache`).
* **Hashing/Integritas:** Crate `sha2` (SHA-256 dengan akselerasi instruksi SHA-NI CPU).

---

## 4. Performance & Throughput Constraints (5 GHz Wi-Fi Target)

Agen wajib menerapkan seluruh aturan optimasi berikut agar kecepatan transfer mampu menjenuhkan *bandwidth* Wi-Fi 5 GHz (40–85+ MB/s):

1. **Chunk Size:** Ukuran payload data standar per frame `DATA_CHUNK` adalah **512 KB (`524.288` bytes)** (selaras kelipatan blok 4 KB flash/SSD).
2. **Zero-Allocation & Zero-Double-Copy Transfer Loop:**
* **Android (`SSLSocket` Stream I/O):** Dilarang menggabungkan `DirectByteBuffer` dengan `SSLSocket` `InputStream`/`OutputStream` (yang memicu penyalinan ganda ke/dari heap). Alokasikan **satu** `ByteArray(524_288 + 12)` per worker stream sebelum loop dimulai dan gunakan ulang buffer tersebut secara langsung.
* **Linux (Rust):** Gunakan ulang buffer `BytesMut` atau `Vec<u8>` berkapasitas tetap (`524_288 + 12` bytes) per task.


3. **Full-Chunk Read Enforcement (TLS 16 KB Record Mitigation):**
* Karena record TLS 1.3 maksimal berukuran 16 KB, pembaca jaringan **wajib** menggunakan pembacaan penuh (`DataInputStream.readFully` di Kotlin dan `tokio::io::AsyncReadExt::read_exact` di Rust) hingga seluruh payload frame (`524.288` bytes) terkumpul utuh sebelum mendorongnya ke *bounded channel*.


4. **Pre-Connect Socket Tuning (TCP Window Scaling RFC 7323):**
* Setel `SO_SNDBUF` dan `SO_RCVBUF` minimal **2 MB (`2 * 1024 * 1024` bytes)** dan `SO_REUSEADDR = true`.
* **Kritis (Android/JVM):** Pada klien, gunakan konstruktor kosong `Socket()` lalu setel `receiveBufferSize` & `sendBufferSize` **SEBELUM** memanggil `socket.connect()`. Pada server, setel `ServerSocket().apply { receiveBufferSize = ... }` **SEBELUM** memanggil `bind()`.
* Aktifkan `TCP_NODELAY = true` pada semua soket setelah terhubung.


5. **Bounded Backpressure Queue & Single-Writer Disk Serialization:**
* Setiap worker stream wajib menggunakan antrean terbatas (**kapasitas 8 chunk penuh**: `Channel(capacity = 8)` di Kotlin dan `tokio::sync::mpsc::channel(8)` di Rust) antara pembaca jaringan dan penulis disk (total buffer in-flight ~4 MB per worker).
* Di sisi penerima Android, arahkan chunk dari maksimal 4 worker jaringan ke **1 dedicated disk writer coroutine** untuk menghindari *lock contention* pada `ParcelFileDescriptor`.


6. **Disk Pre-Allocation:**
* Sebelum menerima data file besar, penerima wajib mengalokasikan ruang file penuh terlebih dahulu (`File::set_len` / `fallocate` di Rust; `Os.posix_fallocate` di Android API 21+) untuk mencegah fragmentasi penyimpanan.


7. **Per-Segment Streaming Verification (Zero Re-Read):**
* Setiap worker stream menghitung digest SHA-256 secara *streaming* hanya untuk rentang *byte offset* yang ditanganinya. Penerima memverifikasi digest per-segmen saat chunk diterima di memori tanpa perlu membaca ulang seluruh file dari disk setelah transfer selesai.


8. **Parallel Streams & Sequential Streaming Tar:**
* Untuk `mode == "raw"` dengan ukuran file **> 16 MB**, klien membuka hingga **4 koneksi TCP paralel** berbasis rentang *offset* file.
* Untuk `mode == "tar_stream"` (pengiriman **> 10 file kecil** dengan rata-rata < 1 MB), pengirim membungkusnya secara *on-the-fly* menjadi aliran arsip **TAR tanpa kompresi** dan **wajib menggunakan 1 worker stream tunggal** (`agreed_streams = 1`) agar penerima dapat mengekstraknya secara sekuensial tanpa *double disk I/O*.


9. **Kernel & Radio Diagnostics:**
* **Linux:** Baca `/proc/sys/net/core/rmem_max` saat startup; tampilkan peringatan log jika < 2 MB.
* **Android:** Periksa `WifiInfo.frequency`; tampilkan indikator peringatan di UI jika perangkat terhubung ke pita **2.4 GHz (< 5000 MHz)** alih-alih **5 GHz (>= 5000 MHz)**.



---

## 5. Agent Workflow & Verification Rules

1. **Protocol-First Development:** Implementasikan dan uji *binary serializer/deserializer* dengan vektor byte statis yang identik di Rust dan Kotlin (mengacu pada `PROTOCOL.md`) sebelum menulis kode soket jaringan.
2. **Strict Error & Resource Handling:**
* **Rust:** Dilarang menggunakan `.unwrap()` atau `.expect()` pada jalur jaringan/I/O produksi; gunakan `thiserror` atau `anyhow`.
* **Kotlin:** Tutup seluruh `ParcelFileDescriptor`, `InputStream`/`OutputStream`, dan `Socket` menggunakan blok `.use { }`. Tangani `CancellationException` secara eksplisit.


3. **Build & Verification Commands:**
* **Linux:** Wajib lulus `cargo clippy -- -D warnings` dan `cargo test`.
* **Android:** Wajib lulus `./gradlew testDebugUnitTest` dan `./gradlew lintDebug`.


4. **No Hallucinated APIs:** Gunakan hanya API resmi Android SDK (`minSdk = 26`, `targetSdk = 35`) dan crate stabil dari `crates.io`.

---

## 6. Implementation Roadmap

* [ ] **Phase 1 (Protocol & Framing):** Implementasikan encoder/decoder biner Big-Endian di Rust (`linux/src/protocol.rs`) dan Kotlin (`android/.../network/ProtocolCodec.kt`) sesuai `PROTOCOL.md`, serta verifikasi dengan *cross-platform byte vector unit tests*.
* [ ] **Phase 2 (mDNS Discovery & Diagnostics):** Implementasikan service advertisement & discovery `_lanxfer._tcp.local.` di Linux dan Android beserta prioritas IPv4, deteksi frekuensi 5 GHz, `Network` binding, & `rmem_max`.
* [ ] **Phase 3 (High-Speed Single-Stream Transfer):** Implementasikan soket TCP/TLS dengan pre-connect buffer tuning 2 MB, `readFully`/`read_exact`, bounded backpressure queue, transfer file tunggal 512 KB chunk, dan validasi SHA-256 segmen.
* [ ] **Phase 4 (Parallel Streams & Sequential Streaming Tar):** Tambahkan dukungan hingga 4 koneksi TCP paralel berbasis rentang offset untuk file besar (> 16 MB) dengan staging `cacheDir` di Android, serta *uncompressed streaming tar* (1 stream) untuk banyak file kecil.
* [ ] **Phase 5 (Security & Pairing):** Integrasikan `rustls` / Android `SSLSocket` (TLS 1.3 `TLS_AES_128_GCM_SHA256` + *Session Resumption*) dengan sertifikat *self-signed* dan verifikasi PIN 6-digit / QR code.
* [ ] **Phase 6 (UI & Background Polish):** Lengkapi UI Jetpack Compose (progres transfer MB/s real-time, indikator pita Wi-Fi), `ForegroundService` + `WifiLock`, dan antarmuka CLI/IPC di Linux.