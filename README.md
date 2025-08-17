# DUSTTRAP Emulation Project

## Overview
This project emulates the core TTPs of the DUSTTRAP dropper as described in recent threat intelligence. It consists of two stages:

- **Stage 1 (`w3wp.exe`)**: Checks for a mutex, decrypts an encrypted PE file (`resources.dll.mui`) using AES-128-CFB with the hardcoded key `JACOBTHREATSPACE`, and reflectively loads Stage 2 into memory.
- **Stage 2 (memory-loaded)**: Trojanizes a legitimate DLL to load embedded shellcode into memory. Optionally, writes the shellcode to disk as `windefend.exe` and creates a Windows service for persistence (toggleable in code). Fails gracefully if not running as admin.

## Compilation (MinGW)

### Prerequisites
- [MinGW-w64](http://mingw-w64.org/) toolchain installed and in your PATH
- Windows development environment

### Build Stage 2 (DLL)
```
x86_64-w64-mingw32-gcc -shared -o stage2_dropper.dll stage2_dropper.c -lshlwapi -luser32 -ladvapi32 -lole32 -lshell32
```

### Encrypt Stage 2 as resources.dll.mui
```
x86_64-w64-mingw32-gcc -o utils.exe utils.c -ladvapi32
./utils.exe stage2_dropper.dll resources.dll.mui
```

### Build Stage 1 (EXE)
```
x86_64-w64-mingw32-gcc -o w3wp.exe w3wp.c -ladvapi32
```

## Usage
1. **Build Stage 2**: Compile `stage2_dropper.c` as a DLL, encrypt it with AES-128-CFB using the key `JACOBTHREATSPACE`, and save as `resources.dll.mui`.
2. **Build Stage 1**: Compile `w3wp.c` as `w3wp.exe`.
3. **Run**: Place `w3wp.exe` and `resources.dll.mui` in the same directory and execute `w3wp.exe`.

```
w3wp.exe
```

## Features
- Single-instance enforcement via mutex.
- AES-128-CFB decryption with hardcoded key.
- Reflective PE loading.
- DLL trojanization for in-memory shellcode execution.
- Optional Windows service persistence.
- Graceful failure if not admin.

## Legal & Ethical Warning
**This project is for educational and red team research purposes only. Do not use on systems you do not own or have explicit permission to test. Misuse may be illegal.**
