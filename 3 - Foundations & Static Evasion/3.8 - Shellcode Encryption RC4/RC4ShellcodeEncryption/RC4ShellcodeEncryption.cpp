#include <windows.h>
#include <iostream>

// ===== RC4 Implementation =====

	// Swap two bytes
void swap(unsigned char* a, unsigned char* b) {
	unsigned char tmp = *a;
	*a = *b;
	*b = tmp;
}

// Key Scheduling Algorithm (KSA) - Initializes the RC4 state array using the key
void KSA(unsigned char* s, unsigned char* key, int keyL) {
	int j = 0;
	for (int i = 0; i < 256; i++) s[i] = i;

	for (int i = 0; i < 256; i++) {
		j = (j + s[i] + key[i % keyL]) % 256;
		swap(&s[i], &s[j]);
	}
}

// Pseudo-Random Generation Algorithm (PRGA) - Generates the keystream
unsigned char* PRGA(unsigned char* s, unsigned int len) {
	int i = 0, j = 0;
	auto* keystream = (unsigned char*)malloc(len);
	for (unsigned int k = 0; k < len; k++) {
		i = (i + 1) % 256;
		j = (j + s[i]) % 256;
		swap(&s[i], &s[j]);
		keystream[k] = s[(s[i] + s[j]) % 256];
	}
	return keystream;
}

// RC4 encryption/decryption function
unsigned char* RC4(unsigned char* plaintext, unsigned char* ciphertext, unsigned char* key, unsigned int keyL, unsigned int messageL) {
	unsigned char s[256];
	KSA(s, key, keyL);
	unsigned char* keystream = PRGA(s, messageL);
	for (unsigned int i = 0; i < messageL; i++) {
		ciphertext[i] = plaintext[i] ^ keystream[i]; // XOR with keystream
	}
	free(keystream);
	return ciphertext;
}

// ======= MAIN FUNCTION =======
int main() {
	// Encryption key (example key)
	unsigned char key[] = { 0x13, 0x37, 0xBE, 0xEF };

	unsigned char shellcode[] = "\x00\xff";

	size_t shellcode_len = sizeof(shellcode) - 1;

	// Allocate memory for encrypted and decrypted data
	unsigned char* encrypted = (unsigned char*)malloc(shellcode_len);
	unsigned char* decrypted = (unsigned char*)malloc(shellcode_len);

	// Encrypt the shellcode
	RC4(shellcode, encrypted, key, sizeof(key), shellcode_len);

	// Print the encrypted shellcode in \x format
	std::cout << "[*] Encrypted:\n\"";
	for (size_t i = 0; i < shellcode_len; i++) {
		printf("\\x%02x", encrypted[i]);
		if ((i + 1) % 16 == 0 && i + 1 != shellcode_len)
			std::cout << "\"\n\"";
	}
	std::cout << "\"\n\n";

	// Decrypt the shellcode back to original
	RC4(encrypted, decrypted, key, sizeof(key), shellcode_len);

	// Print the decrypted shellcode
	std::cout << "[*] Decrypted:\n";
	for (size_t i = 0; i < shellcode_len; i++)
		printf("\\x%02X", decrypted[i]);
	std::cout << "\n\n";

	// Free allocated memory
	free(encrypted);
	free(decrypted);
	return 0;
}

