#include <iostream>
#include "layered_str_enc.h"

int main()
{
    const char* url = MACRO_LAYERED_STR_ENC("https://api.example.com/v2");
    printf("URL : %s\n", url);
}

