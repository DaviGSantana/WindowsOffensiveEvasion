// Based on original code from:
// https://cocomelonc.github.io/malware/2025/05/29/malware-cryptography-42.html

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define ROUNDS 45
#define BLOCK_BYTES 16

uint64_t roundKeys[ROUNDS];

// Generate the CRC32 table
uint32_t crc32Table[256];
void generateCrc32Table() {
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int j = 0; j < 8; j++) {
			c = (c & 1) ? (0xEDB88320 ^ (c >> 1)) : (c >> 1);
		}
		crc32Table[i] = c;
	}
}

uint32_t crc32(const unsigned char* data, size_t length) {
	uint32_t crc = 0xFFFFFFFF;
	for (size_t i = 0; i < length; i++) {
		crc = crc32Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
	}
	return crc ^ 0xFFFFFFFF;
}

void parseHexKey(const char* keyStr, uint64_t key[2]) {
	char buffer[17] = { 0 };
	strncpy(buffer, keyStr, 16);
	key[0] = strtoull(buffer, NULL, 16);
	strncpy(buffer, keyStr + 16, 16);
	key[1] = strtoull(buffer, NULL, 16);
}

uint64_t rol(uint64_t x, int r) {
	return (x << r) | (x >> (64 - r));
}

uint64_t ror(uint64_t x, int r) {
	return (x >> r) | (x << (64 - r));
}

void speckKeySchedule(uint64_t key[2]) {
	roundKeys[0] = key[0];
	uint64_t b = key[1];
	for (int i = 0; i < ROUNDS - 1; i++) {
		b = (ror(b, 8) + roundKeys[i]) ^ i;
		roundKeys[i + 1] = rol(roundKeys[i], 3) ^ b;
	}
}

void speckEncrypt(uint64_t* x, uint64_t* y) {
	for (int i = 0; i < ROUNDS; i++) {
		*x = (ror(*x, 8) + *y) ^ roundKeys[i];
		*y = rol(*y, 3) ^ *x;
	}
}

void speckDecrypt(uint64_t* x, uint64_t* y) {
	for (int i = ROUNDS - 1; i >= 0; i--) {
		*y = ror(*y ^ *x, 3);
		*x = rol((*x ^ roundKeys[i]) - *y, 8);
	}
}

// Simple 64-bit random number generator
uint64_t rand64() {
	return ((uint64_t)rand() << 32) | rand();
}

int main() {
	generateCrc32Table();
	srand((unsigned int)time(NULL)); // Seed for random IV

	unsigned char payload[] = "\xb7\xd6\x35\x14\x03\x1b\x35\x86\x0d\xbc\x35\x4d\x42";


	const char* keyStr = "f7Ea9C2b4D10xL8zQ5Wk3P6rIeG0jN7o";
	//const char* keyStr = "A9xK4R0E2Wc6B1D8P5N7ZL3GJQPfIeMy";
	//const char* keyStr = "19181110090801001110980801000908";
	uint64_t key[2];
	parseHexKey(keyStr, key);
	speckKeySchedule(key);

	int payloadLen = sizeof(payload) - 1;
	int paddedLen = (payloadLen + BLOCK_BYTES - 1) & ~(BLOCK_BYTES - 1);

	// Allocate buffer for IV + encrypted shellcode
	unsigned char* encryptedBuffer = (unsigned char*)calloc(1, BLOCK_BYTES + paddedLen);
	if (!encryptedBuffer) return 1;

	// Copy shellcode to encryption buffer (implicit zero padding)
	memcpy(encryptedBuffer + BLOCK_BYTES, payload, payloadLen);

	// Create random IV and place it at the start of the buffer
	uint64_t* iv = (uint64_t*)encryptedBuffer;
	iv[0] = rand64();
	iv[1] = rand64();

	// Speck encryption in CBC mode
	uint64_t prev[2] = { iv[0], iv[1] };
	for (int i = 0; i < paddedLen; i += BLOCK_BYTES) {
		uint64_t* block = (uint64_t*)(encryptedBuffer + BLOCK_BYTES + i);
		block[0] ^= prev[0];
		block[1] ^= prev[1];
		speckEncrypt(&block[0], &block[1]);
		prev[0] = block[0];
		prev[1] = block[1];
	}

	printf("Encrypted Shellcode + IV:\n");
	for (int i = 0; i < BLOCK_BYTES + paddedLen; i++) {
		printf("\\x%02x", encryptedBuffer[i]);
	}
	printf("\n\n");

	// ==================== DECRYPTION ====================
	unsigned char* decryptBuffer = (unsigned char*)malloc(paddedLen);
	memcpy(decryptBuffer, encryptedBuffer + BLOCK_BYTES, paddedLen);

	uint64_t prevDecrypt[2] = { iv[0], iv[1] };
	for (int i = 0; i < paddedLen; i += BLOCK_BYTES) {
		uint64_t* block = (uint64_t*)(decryptBuffer + i);
		uint64_t temp[2] = { block[0], block[1] };
		speckDecrypt(&block[0], &block[1]);
		block[0] ^= prevDecrypt[0];
		block[1] ^= prevDecrypt[1];
		prevDecrypt[0] = temp[0];
		prevDecrypt[1] = temp[1];
	}

	// CRC32 verification
	uint32_t origCrc = crc32(payload, payloadLen);
	uint32_t decCrc = crc32(decryptBuffer, payloadLen);

	printf("Decrypted Payload CRC32: 0x%08X\n", decCrc);
	printf("Original  Payload CRC32: 0x%08X\n", origCrc);

	if (origCrc == decCrc)
		printf("\nDecryption OK: payload restored.\n");
	else
		printf("\nDecryption FAILED: corruption detected.\n");

	free(encryptedBuffer);
	free(decryptBuffer);
	return 0;
}