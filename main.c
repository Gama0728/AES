#include "aes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_char_to_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    size_t hex_len = strlen(hex);
    if (hex_len != out_len * 2) {
        return 0;
    }

    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_char_to_nibble(hex[i * 2]);
        int lo = hex_char_to_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", data[i]);
    }
    putchar('\n');
}

static void usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s encrypt <32-hex-key> <plaintext>\n", prog);
    printf("  %s decrypt <32-hex-key> <ciphertext-hex>\n", prog);
    printf("\nExamples:\n");
    printf("  %s encrypt 2b7e151628aed2a6abf7158809cf4f3c \"Hello AES\"\n", prog);
    printf("  %s decrypt 2b7e151628aed2a6abf7158809cf4f3c 6f...<hex>\n", prog);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        usage(argv[0]);
        return 1;
    }

    const char *mode = argv[1];
    const char *key_hex = argv[2];
    const char *input = argv[3];

    uint8_t key[AES_128_KEY_SIZE];
    if (!hex_to_bytes(key_hex, key, AES_128_KEY_SIZE)) {
        fprintf(stderr, "Invalid key. Expect 32 hex characters for AES-128.\n");
        return 1;
    }

    aes128_ctx_t ctx;
    aes128_init(&ctx, key);

    if (strcmp(mode, "encrypt") == 0) {
        size_t out_len = 0;
        const uint8_t *plain = (const uint8_t *)input;
        size_t plain_len = strlen(input);

        uint8_t *cipher = aes128_ecb_encrypt_pkcs7(&ctx, plain, plain_len, &out_len);
        if (!cipher) {
            fprintf(stderr, "Encryption failed (memory error).\n");
            return 1;
        }

        print_hex(cipher, out_len);
        free(cipher);
        return 0;
    }

    if (strcmp(mode, "decrypt") == 0) {
        size_t input_len = strlen(input);
        if ((input_len % 2) != 0) {
            fprintf(stderr, "Ciphertext hex length must be even.\n");
            return 1;
        }

        size_t cipher_len = input_len / 2;
        uint8_t *cipher = (uint8_t *)malloc(cipher_len);
        if (!cipher) {
            fprintf(stderr, "Memory allocation failed.\n");
            return 1;
        }
        if (!hex_to_bytes(input, cipher, cipher_len)) {
            fprintf(stderr, "Ciphertext is not valid hex.\n");
            free(cipher);
            return 1;
        }

        size_t plain_len = 0;
        uint8_t *plain = aes128_ecb_decrypt_pkcs7(&ctx, cipher, cipher_len, &plain_len);
        free(cipher);

        if (!plain) {
            fprintf(stderr, "Decryption failed (bad padding/key/ciphertext).\n");
            return 1;
        }

        fwrite(plain, 1, plain_len, stdout);
        putchar('\n');
        free(plain);
        return 0;
    }

    usage(argv[0]);
    return 1;
}
