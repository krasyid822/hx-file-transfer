# PROTOCOL.md — LXFR Binary Wire Protocol Specification (v1)
> **STATUS: LOCKED WIRE SPECIFICATION (v1.0)**
> Dokumen ini adalah *Single Source of Truth* untuk komunikasi jaringan antara klien/server **Android (Kotlin)** dan **Linux (Rust)**.

## 1. General Rules
- **Byte Order (Endianness):** Seluruh bilangan bulat multi-byte (`u16`, `u32`, `u64`) wajib dikodekan dalam **Big-Endian** (Network Byte Order).
- **String Encoding:** Seluruh teks menggunakan **UTF-8** tanpa *null-terminator*.
- **Service Discovery (mDNS):**
  - Service Type: `_lanxfer._tcp.local.`
  - Prioritas Resolusi Alamat: **IPv4 (`A` record)** didahulukan; **IPv6 (`AAAA` record)** hanya digunakan sebagai *fallback*.
  - TXT Records Wajib:
    - `v=1` (Versi protokol)
    - `name=<Nama Perangkat>` (UTF-8, maks 64 bytes)
    - `os=<android|linux>`
    - `fp=<SHA-256 Fingerprint Sertifikat TLS dalam Hex lowercase>`

---

## 2. Frame Header Structure (10 Bytes Fixed)
Setiap pesan pada **Control Stream** maupun **Data Worker Stream** diawali oleh header tetap sepanjang **10 bytes**:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Magic Bytes ("LXFR")                     |  (4 bytes)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Version    |  Message Type |         Payload Length        |  (1 + 1 + 2 bytes atas)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Payload Length (lanjutan)   |                               |  (2 bytes bawah)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                     Payload (0 .. N bytes)                    |
...                                                           ...

```

| Offset | Ukuran | Tipe | Deskripsi |
| --- | --- | --- | --- |
| `0` | 4 bytes | `[u8; 4]` | **Magic Bytes:** `0x4C, 0x58, 0x46, 0x52` (ASCII `"LXFR"`) |
| `4` | 1 byte | `u8` | **Version:** `0x01` |
| `5` | 1 byte | `u8` | **Message Type:** Kode jenis pesan (lihat Bagian 3) |
| `6` | 4 bytes | `u32` | **Payload Length:** Panjang payload dalam byte (maksimum `4_194_304` / 4 MB) |

*Catatan Validasi:* Jika `Magic Bytes != "LXFR"`, `Version != 0x01`, atau `Payload Length > 4_194_304`, penerima wajib segera menutup koneksi untuk mencegah *memory exhaustion attack*. Pembaca jaringan wajib memanggil `read_exact` / `readFully` untuk mengumpulkan seluruh `Payload Length` byte sebelum meneruskan frame ke antrean pemrosesan.

---

## 3. Message Types & Payload Formats

### `0x01` — `HELLO` (Control Stream Handshake)

Dikirim oleh pengirim segera setelah koneksi TLS terbentuk.

* **Payload (UTF-8 JSON):**

```json
{
  "device_id": "uuid-v4-string",
  "device_name": "Lenovo-IdeaPad-Linux",
  "max_streams": 4,
  "chunk_size": 524288
}

```

### `0x02` — `HELLO_ACK` (Control Stream Handshake Response)

Dikirim oleh penerima sebagai respons atas `HELLO`, menyertakan *session token* 32-byte (hex) yang digunakan untuk mengautentikasi koneksi **Data Worker Stream** paralel.

* **Payload (UTF-8 JSON):**

```json
{
  "accepted": true,
  "session_token": "64-char-hex-string",
  "agreed_streams": 4,
  "agreed_chunk_size": 524288
}

```

### `0x03` — `TRANSFER_OFFER` (Control Stream)

Menawarkan satu file, multi-file, atau aliran TAR (`tar_stream`).

* **Payload (UTF-8 JSON):**

```json
{
  "transfer_id": "uuid-v4-transfer",
  "mode": "raw",
  "total_bytes": 1073741824,
  "files": [
    {
      "file_id": 0,
      "relative_path": "video_liburan.mp4",
      "size": 1073741824
    }
  ]
}

```

* **Aturan `mode`:**
* `"raw"`: Transfer file langsung berbasis *byte offset* (mendukung 1 hingga 4 segmen paralel).
* `"tar_stream"`: Agregasi banyak file kecil menjadi satu aliran TAR tanpa kompresi. **Wajib menggunakan 1 segmen/worker tunggal** (`worker_index = 0`) agar penerima dapat mengekstrak file secara sekuensial langsung dari memori tanpa menulis file `.tar` perantara ke disk.



### `0x04` — `TRANSFER_ACCEPT` (Control Stream)

Penerima menyetujui transfer (setelah melakukan *disk pre-allocation*) dan menetapkan pembagian rentang byte (*segments*) untuk setiap worker agar verifikasi hash dapat berjalan paralel tanpa membaca ulang file dari disk.

* **Payload (UTF-8 JSON):**

```json
{
  "transfer_id": "uuid-v4-transfer",
  "accepted": true,
  "segments": [
    { "file_id": 0, "worker_index": 0, "start_offset": 0, "end_offset": 268435456 },
    { "file_id": 0, "worker_index": 1, "start_offset": 268435456, "end_offset": 536870912 },
    { "file_id": 0, "worker_index": 2, "start_offset": 536870912, "end_offset": 805306368 },
    { "file_id": 0, "worker_index": 3, "start_offset": 805306368, "end_offset": 1073741824 }
  ]
}

```

*(Catatan: Jika `mode == "tar_stream"` atau `total_bytes <= 16_777_216` (16 MB), array `segments` wajib hanya berisi **1 objek** dengan `worker_index: 0`).*

### `0x05` — `WORKER_AUTH` (Data Worker Stream — Pesan Pertama)

Setiap soket paralel tambahan (1 hingga 4 koneksi, menggunakan *TLS Session Resumption*) wajib mengirim frame ini sebagai pesan pertama untuk mengikat soket ke sesi transfer yang sah.

* **Payload (Binary Fixed 49 Bytes):**
* `0..32` (32 bytes): Raw bytes `session_token`
* `32..48` (16 bytes): Raw UUID bytes `transfer_id`
* `48` (1 byte): `worker_index` (`0`..`3`)



### `0x06` — `DATA_CHUNK` (Data Worker Stream)

Membawa potongan data file mentah tanpa *overhead* JSON.

* **Payload (Binary):**
* `0..4` (4 bytes, `u32`): `file_id`
* `4..12` (8 bytes, `u64`): `byte_offset` (posisi penulisan absolut di dalam file tujuan atau aliran TAR)
* `12..N` (`N - 12` bytes): `raw_data` (ukuran standar `524.288` bytes, atau lebih kecil pada akhir segmen)



### `0x07` — `SEGMENT_COMPLETE` (Data Worker Stream — Pesan Terakhir Worker)

Dikirim oleh masing-masing worker stream tepat setelah seluruh byte pada rentang segmennya (`start_offset..end_offset`) selesai dikirim, menyertakan digest SHA-256 yang dihitung secara *streaming* di memori selama pengiriman segmen tersebut.

* **Payload (Binary Fixed 37 Bytes):**
* `0..4` (4 bytes, `u32`): `file_id`
* `4` (1 byte): `worker_index` (`0`..`3`)
* `5..37` (32 bytes): Raw SHA-256 digest untuk segmen ini



### `0x08` — `TRANSFER_ACK` (Control Stream)

Dikirim oleh penerima setelah seluruh segmen selesai ditulis ke disk, file staging dipublikasikan ke tujuan akhir, dan seluruh `SEGMENT_COMPLETE` digest cocok.

* **Payload (UTF-8 JSON):**

```json
{
  "transfer_id": "uuid-v4-transfer",
  "verified": true
}

```

### `0xFF` — `ERROR` (Control / Data Stream)

Menghentikan sesi saat terjadi kesalahan (ruang disk penuh, hash segmen tidak cocok, ditolak pengguna).

* **Payload (UTF-8 JSON):**

```json
{
  "code": "SEGMENT_HASH_MISMATCH",
  "message": "SHA-256 mismatch on file_id 0 worker 2"
}

```

---

## 4. Connection & Transfer State Machine

1. **Discovery & Interface Binding:** Penerima mengiklankan `_lanxfer._tcp.local.` pada port TCP. Pengirim memprioritaskan IPv4; Android mengikat soket ke interface `TRANSPORT_WIFI`.
2. **Control Connection:** Pengirim membuka 1 koneksi TLS 1.3 (dengan buffer soket 2 MB disetel sebelum `connect()`) → bertukar `HELLO` (`0x01`) dan `HELLO_ACK` (`0x02`).
3. **Offer, Pre-Allocation & Segmentation:** Pengirim mengirim `TRANSFER_OFFER` (`0x03`). Penerima mengalokasikan ukuran file di disk (`cacheDir` staging untuk file multi-segmen > 16 MB di Android), membagi file menjadi 1 segmen (`tar_stream` atau `<= 16 MB`) atau hingga 4 segmen (`raw > 16 MB`), dan membalas `TRANSFER_ACCEPT` (`0x04`).
4. **Parallel Data Streams:** Pengirim membuka koneksi worker sesuai jumlah segmen (memanfaatkan *TLS Session Resumption*). Setiap worker mengirim `WORKER_AUTH` (`0x05`), memompa `DATA_CHUNK` (`0x06`) berurutan di dalam segmennya sambil memperbarui hasher SHA-256 lokal, lalu menutup segmen dengan `SEGMENT_COMPLETE` (`0x07`).
5. **Verification & Teardown:** Penerima memverifikasi digest tiap segmen secara *on-the-fly* saat menerima chunk, memublikasikan file (`IS_PENDING = 0`), dan mengirim `TRANSFER_ACK` (`0x08`).

---

## 5. Cross-Platform Static Test Vectors (Phase 1 Verification)

Unit test di Rust dan Kotlin **wajib** menghasilkan dan mem-parsing susunan byte yang persis sama untuk vektor berikut:

### Vector A: Frame Header `HELLO` dengan panjang payload 12 bytes

* **Hex:** `4C 58 46 52 01 01 00 00 00 0C`
* **Rincian:**
* Magic: `4C 58 46 52` (`"LXFR"`)
* Version: `01`
* Type: `01` (`HELLO`)
* Length: `00 00 00 0C` (`12`)



### Vector B: Frame `DATA_CHUNK` pada `file_id = 1`, `offset = 524288` (`0x00080000`), payload data 4 bytes (`DE AD BE EF`)

* **Total Payload Length:** `4 (file_id) + 8 (offset) + 4 (data) = 16 bytes` (`0x00000010`)
* **Hex Lengkap (26 bytes):**
```text
4C 58 46 52             // Magic: "LXFR"
01                      // Version: 1
06                      // Type: DATA_CHUNK (0x06)
00 00 00 10             // Payload Length: 16
00 00 00 01             // file_id: 1 (u32 BE)
00 00 00 00 00 08 00 00 // byte_offset: 524288 (u64 BE)
DE AD BE EF             // raw_data: [0xDE, 0xAD, 0xBE, 0xEF]

```



### Vector C: Frame `SEGMENT_COMPLETE` pada `file_id = 1`, `worker_index = 2`, dan digest 32-byte penuh `0xAA`

* **Total Payload Length:** `4 (file_id) + 1 (worker_index) + 32 (sha256) = 37 bytes` (`0x00000025`)
* **Hex Lengkap (47 bytes):**
```text
4C 58 46 52             // Magic: "LXFR"
01                      // Version: 1
07                      // Type: SEGMENT_COMPLETE (0x07)
00 00 00 25             // Payload Length: 37
00 00 00 01             // file_id: 1 (u32 BE)
02                      // worker_index: 2 (u8)
AA AA AA AA AA AA AA AA // sha256 [0..8]
AA AA AA AA AA AA AA AA // sha256 [8..16]
AA AA AA AA AA AA AA AA // sha256 [16..24]
AA AA AA AA AA AA AA AA // sha256 [24..32]

```
