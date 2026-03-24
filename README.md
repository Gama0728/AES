# AES Encryption/Decryption in C (No OpenSSL)

This project implements **AES-128** from scratch in C:
- Key expansion
- Block encryption/decryption
- ECB mode for arbitrary-size data
- PKCS#7 padding

No external crypto library is used.

## Files

- `aes.h` - public API
- `aes.c` - AES core implementation (S-Box, rounds, key schedule, ECB + PKCS#7)
- `main.c` - CLI demo app

## Build

Using GCC/MinGW in PowerShell:

```powershell
gcc -std=c11 -O2 -Wall -Wextra -pedantic main.c aes.c -o aes_demo
```

Using MSVC Developer Command Prompt:

```powershell
cl /W4 /EHsc main.c aes.c /Fe:aes_demo.exe
```

## Run

Encrypt:

```powershell
.\aes_demo encrypt 2b7e151628aed2a6abf7158809cf4f3c "Hello AES"
```

Output is ciphertext in hex.

Decrypt:

```powershell
.\aes_demo decrypt 2b7e151628aed2a6abf7158809cf4f3c <ciphertext_hex>
```

## Notes

- This is educational/demo code.
- ECB mode is insecure for many real-world use cases because it leaks data patterns.
- For production, prefer authenticated modes (for example, AES-GCM) and established crypto libraries.
