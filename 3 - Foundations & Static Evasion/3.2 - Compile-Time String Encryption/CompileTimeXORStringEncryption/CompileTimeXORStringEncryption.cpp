#include <iostream>
#include "StringCrypter.h"

int main() {
    const char* msg = ENC_STR("hello world");
    const char* msg2 = "hello world2";

    printf("%s\n", msg);
    printf("%s\n", msg2);


    // Or as a named object
    static EncryptedString secret("my secret");
    printf("%s\n", secret.get());
}