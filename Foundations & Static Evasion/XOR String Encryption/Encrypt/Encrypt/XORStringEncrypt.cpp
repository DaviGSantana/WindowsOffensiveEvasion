#include <iostream>
#include <string>
#include <iomanip>

std::string XorEncrypt(const std::string& input, unsigned char key) {
	std::string output = input;

	for (char& c : output)
		c ^= key;

	return output;
}

int main() {
	std::string plaintext = "Hello, World!";
	unsigned char key = 0x5A;

	std::string encrypted = XorEncrypt(plaintext, key);

	std::cout << "unsigned char encrypted[] = {\n	";

	for (size_t i = 0; i < encrypted.size(); i++) {
		std::cout << "0x"
			<< std::uppercase
			<< std::setw(2)
			<< std::setfill('0')
			<< std::hex
			<< (int)(unsigned char)encrypted[i];

		if (i != encrypted.size() - 1)
			std::cout << ", ";

		if ((i + 1) % 8 == 0)
			std::cout << "\n	";
	}

	std::cout << "\n};\n";
	return 0;
}