#include <iostream>
#include "StringCrypter.h"

int main() {
	const char* msg = ENC_MSG("Hello, world!");
	const char* msg2 = "Hello, wordl!";

	printf("%s\n", msg);
	printf("%s\n", msg2);

	static EncryptedString secret("my secret");
	printf("%s\n", secret.get());
}