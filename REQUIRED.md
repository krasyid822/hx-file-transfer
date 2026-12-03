# Catatan Perintah & Log Setup Environment Development

Dokumentasi rangkuman perintah CLI, versi paket sistem, dan log instalasi toolchain pengembangan di **CachyOS** (Fish shell).

---

## 1. SDKMAN! CLI Reference

**Sintaks dasar:**
```fish
sdk <COMMAND> [ARGUMENTS]
```

| Command | Alias | Deskripsi |
| --- | --- | --- |
| `install` | `i` | Menginstal versi SDK tertentu |
| `uninstall` | `rm` | Menghapus versi SDK yang terinstal |
| `list` | `ls` | Menampilkan daftar SDK atau versi SDK yang tersedia |
| `use` | `u` | Menggunakan versi SDK tertentu pada sesi shell aktif |
| `default` | `d` | Menetapkan versi default SDK secara global |
| `current` | `c` | Menampilkan versi default SDK yang sedang aktif |
| `home` | `h` | Menampilkan direktori instalasi versi SDK tertentu |
| `env` | `e` | Menggunakan versi SDK berdasarkan konfigurasi proyek |
| `upgrade` | `ug` | Memperbarui SDK ke versi yang direkomendasikan |
| `update` | - | Memperbarui daftar katalog SDK dan versinya |
| `selfupdate` | - | Memperbarui aplikasi SDKMAN! ke versi terbaru |
| `flush` | - | Membersihkan file sementara dan data cache |
| `config` | - | Mengedit konfigurasi SDKMAN! |
| `version` | `v` | Menampilkan versi SDKMAN! |
| `help` | - | Menampilkan bantuan untuk perintah tertentu |

**Opsi:** `-h`, `--help` (Menampilkan bantuan).

---

## 2. Android SDK Manager (`sdkmanager`)

### Sintaks Penggunaan

```fish
sdkmanager [--uninstall] [<common args>] [--package_file=<file>] [<packages>...]
sdkmanager --update [<common args>]
sdkmanager --list [<common args>]
sdkmanager --list_installed [<common args>]
sdkmanager --licenses [<common args>]
sdkmanager --version
```

### Perintah Utama

* **Instal / Update paket:** `sdkmanager [<packages>...]` (opsi `--install` bersifat opsional; format path seperti `"build-tools;23.0.0"` atau `"platforms;android-23"`).
* **Uninstall paket:** `sdkmanager --uninstall [<packages>...]`
* **Update semua paket terinstal:**
```fish
sdkmanager --update
```


* **Lihat semua paket (terinstal & tersedia):** `sdkmanager --list`
* **Lihat paket yang terinstal saja:** `sdkmanager --list_installed`
* **Tinjau & setujui lisensi:** `sdkmanager --licenses`
* **Cek versi `sdkmanager`:** `sdkmanager --version`

### Argumen Umum (*Common Arguments*)

* `--sdk_root=<sdkRootPath>`: Menggunakan direktori root SDK kustom.
* `--channel=<channelId>`: Menyertakan paket hingga channel tertentu (`0`: Stable, `1`: Beta, `2`: Dev, `3`: Canary).
* `--include_obsolete`: Menampilkan atau memperbarui paket usang (*obsolete*).
* `--newer`: Dengan `--list`, hanya menampilkan paket baru atau yang memiliki pembaruan.
* `--no_https`: Memaksa koneksi menggunakan HTTP alih-alih HTTPS.
* `--proxy=<http | socks>`: Menghubungkan melalui proxy.
* `--proxy_host=<IP/DNS>` & `--proxy_port=<port>`: Alamat dan port server proxy.
* `--verbose`: Menampilkan output log secara mendetail.
* **Environment Variable:** `REPO_OS_OVERRIDE` (`"windows"`, `"macosx"`, atau `"linux"`) untuk mengunduh paket khusus OS tertentu.

---

## 3. Paket Sistem CachyOS (`pacman` & `archlinux-java`)

### Pengecekan Compiler C/C++

Kedua compiler sudah terpasang dan mutakhir di repositori `cachyos-v3` (instalasi ulang dibatalkan):

* **GCC:** `cachyos-v3/gcc` versi `16.2.1+r501+g4c5507b1d4e9-1` (`234,40 MiB`)
* **Clang:** `cachyos-v3/clang` versi `23.1.5-2` (`101,09 MiB`)

```fish
sudo pacman -S gcc
sudo pacman -S clang
```

### Instalasi & Pengaturan Java (OpenJDK)

```fish
sudo pacman -S jdk-openjdk
sudo archlinux-java set java-27-openjdk
```

---

## 4. Instalasi Rust (`rustup` & `cargo`)

### Perintah Instalasi

```fish
curl --proto '=https' --tlsv1.2 -sSf [https://sh.rustup.rs](https://sh.rustup.rs) | sh
```

### Ringkasan Konfigurasi & Hasil Instalasi

* **Host Tuple:** `x86_64-unknown-linux-gnu`
* **Toolchain:** `stable-x86_64-unknown-linux-gnu` — **`rustc 1.100.1`** (`20ddd0171 2026-11-25`)
* **Direktori Rustup:** `/home/rasyidk/.rustup` (`RUSTUP_HOME`)
* **Direktori Cargo:** `/home/rasyidk/.cargo` (`CARGO_HOME`)
* **Binary PATH:** `/home/rasyidk/.cargo/bin` (otomatis ditambahkan ke `~/.profile`, `~/.bashrc`, `~/.zshenv`, dan `~/.config/fish/conf.d/rustup.fish`)

**Komponen Terinstal:**

1. `cargo` (`10.43 MiB`)
2. `clippy` (`5.10 MiB`)
3. `rust-docs` (`23.23 MiB`)
4. `rust-std` (`29.93 MiB`)
5. `rustc` (`81.00 MiB`)
6. `rustfmt` (`2.41 MiB`)

### Aktivasi di Shell Aktif

Untuk memuat variabel `PATH` tanpa menutup sesi terminal saat ini:

```fish
source "$HOME/.cargo/env.fish" # Khusus Fish shell
```

*(Untuk shell POSIX/Bash/Zsh: `. "$HOME/.cargo/env"`)*


## Cara Mendapatkan & Mengelola Android Gradle Plugin (AGP)

### 1. Konsep Dasar
**Android Gradle Plugin (AGP)** tidak diinstal secara global menggunakan *package manager* sistem operasi (seperti `pacman`, `yay`, atau `apt`). AGP merupakan plugin yang terikat per proyek dan diunduh otomatis oleh Gradle dari repositori Maven Google (`google()`), lalu disimpan di *cache* lokal (`~/.gradle/caches/`).

#### Pembagian Pengelolaan Komponen:
* **Dikelola OS / Package Manager:** JDK, Gradle global, dan Android SDK Platform/Command-line Tools (`adb`, `fastboot`).
* **Dikelola Per Proyek (Gradle):** AGP (`com.android.tools.build:gradle`), Kotlin Gradle Plugin, dan *dependencies* aplikasi.

---

### 2. Versi Terbaru & Syarat Kompatibilitas

| Tipe Rilis | Versi AGP | Minimum Gradle | Minimum JDK | Minimum Build Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Stabil** | `9.5.3` | `9.6.0` | `17` | `36.0.0` |
| **Alpha / Preview** | `9.6.0-alpha05` | `9.8.2` | `17` | `37.0.0` |

*(Catatan: Untuk versi `9.6.0-alpha05`, diperlukan juga Kotlin Gradle Plugin minimum versi `2.2.10`).*

---

### 3. Langkah Memperbarui AGP

#### Langkah 1: Sesuaikan Gradle Wrapper
Buka file `gradle/wrapper/gradle-wrapper.properties` dan ubah `distributionUrl`:
```properties
distributionUrl=https\://services.gradle.org/distributions/gradle-9.6.0-bin.zip
```

#### Langkah 2: Ubah Versi AGP di Konfigurasi Proyek
* **Opsi A — Melalui Version Catalog (`gradle/libs.versions.toml`):**
  ```toml
  [versions]
  agp = "9.5.3"
  ```

* **Opsi B — Melalui `build.gradle.kts` (Root Project):**
  ```kotlin
  plugins {
      id("com.android.application") version "9.5.3" apply false
      id("com.android.library") version "9.5.3" apply false
  }
  ```

#### Langkah 3: Sinkronisasi & Unduh Artefak
Jalankan perintah berikut di terminal direktori utama proyek untuk memicu pengunduhan:
```bash
./gradlew --refresh-dependencies
```

## Optimasi

Optimasi ukuran paket pada mode rilis yang menggunakan format **Universal APK** tetap memerlukan konfigurasi penyusutan kode dan aset dengan cara mengaktifkan R8 (*Code Shrinking* + *Obfuscation*), *Resource Shrinking*, serta menyertakan berkas aturan ProGuard pada blok `release`. Ukuran berkas Universal APK dapat ditekan lebih jauh melalui pemangkasan terjemahan bawaan dari *library* pihak ketiga, konversi aset gambar PNG atau JPG menjadi format WebP, penggunaan *XML Vector* untuk ikon sederhana, serta penghapusan `debugSymbolLevel` dari paket akhir. Sebagai langkah mitigasi, pengujian menyeluruh pada *build* rilis wajib dilakukan sebelum publikasi karena pengaktifan `isMinifyEnabled = true` berpotensi memicu *crash* seperti `ClassNotFoundException` atau `NoSuchFieldException` pada *library* berbasis *reflection* (misalnya Gson, Retrofit, atau Moshi versi lama) apabila aturan *keep* di dalam `proguard-rules.pro` belum terkonfigurasi dengan tepat.

## Keystore untuk build Release

ada di /home/rasyidk/vscode/my-keystore/developer-keystore.p12

## Release build

cd android; env LANXFER_KEYSTORE_PW="PASSWORD_KEYSTORE_ANDA" LANXFER_KEY_ALIAS="nama-alias" ./gradlew assembleRelease; cd ..
