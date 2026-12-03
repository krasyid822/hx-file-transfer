#

## Cara menjalankan

Setelah perangkat Android terhubung via USB/ADB di jaringan Wi-Fi 5 GHz yang sama, jalankan:
* Android:
```fish
adb install -r android/app/build/outputs/apk/release/app-release.apk
```
```fish
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```
* Linux TUI:
```fish
./linux/target/release/lanxfer-linux tui --output-dir ~/Unduhan
```
* Linux CLI:
```fish
./linux/target/release/lanxfer-linux daemon
```