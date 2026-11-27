#include <iostream>
#include <string>

std::string XorDecrypt(const std::string& input, unsigned char key) {
	std::string output = input;

	for (char& c : output)
		c ^= key;

	return output;
}

int main() {
	unsigned char encrypted[] = {
		0x12, 0x3F, 0x36, 0x36, 0x35, 0x76, 0x7A, 0x0D,
		0x35, 0x28, 0x36, 0x3E, 0x7B
	};

	std::string ciphertext(
		reinterpret_cast<char*>(encrypted),
		sizeof(encrypted)
	);

	unsigned char key = 0x5A;

	std::string decrypted = XorDecrypt(ciphertext, key);

	std::cout << decrypted << std::endl;
}
