#ifndef AES_H
#define AES_H

#include <stddef.h>
#include <stdint.h>

#define AES_BLOCK_SIZE 16
#define AES_128_KEY_SIZE 16
#define AES_128_ROUNDS 10
#define AES_128_EXP_KEY_SIZE 176

typedef struct {
    uint8_t round_keys[AES_128_EXP_KEY_SIZE];
} aes128_ctx_t;

void aes128_init(aes128_ctx_t *ctx, const uint8_t key[AES_128_KEY_SIZE]);
void aes128_encrypt_block(const aes128_ctx_t *ctx, const uint8_t in[AES_BLOCK_SIZE], uint8_t out[AES_BLOCK_SIZE]);
void aes128_decrypt_block(const aes128_ctx_t *ctx, const uint8_t in[AES_BLOCK_SIZE], uint8_t out[AES_BLOCK_SIZE]);

/* ECB mode over arbitrary-length buffers with PKCS#7 padding. */
uint8_t *aes128_ecb_encrypt_pkcs7(const aes128_ctx_t *ctx, const uint8_t *data, size_t data_len, size_t *out_len);
uint8_t *aes128_ecb_decrypt_pkcs7(const aes128_ctx_t *ctx, const uint8_t *data, size_t data_len, size_t *out_len);

#endif
