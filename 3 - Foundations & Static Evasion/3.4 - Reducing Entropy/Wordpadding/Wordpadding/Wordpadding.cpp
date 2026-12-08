// CONCEPT:
//   Encrypted shellcode has high Shannon entropy (~7.5-8.0).
//   AVs flag binaries with entropy above ~7.2 as suspicious.
//   By compiling a large array of English words into the binary,
//   we add low entropy (.rdata) data that dilutes the overall
//   PE entropy score the AV measures statically.
//
// HOW TO SEE THE EFFECT:
//   1. Compile and run -> note the entropy numbers printed.
//   2. Comment out g_WordPadding usage in main() -> recompile.
//   3. Use "sigcheck -a yourfile.exe" or Detect-It-Easy to
//      compare the real PE entropy before/after.

#include <windows.h>
#include <stdio.h>
#include <math.h>
#include <stdint.h>

double CalculateEntropy(const uint8_t* pData, size_t nSize) {
    if (!pData || nSize == 0)
        return 0.0;

    uint64_t freq[256] = { 0 };

    for (size_t i = 0; i < nSize; i++)
        freq[pData[i]]++;

    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;
        double p = (double)freq[i] / (double)nSize;
        entropy -= p * log2(p);
    }
    return entropy;
}

const uint8_t g_EncryptedShellcode[] = {
    0x9f, 0x3a, 0xc7, 0x1e, 0x82, 0x55, 0xdb, 0x2f,
    0x44, 0xb8, 0x71, 0xed, 0x0a, 0x63, 0xf9, 0x28,
    0xae, 0x17, 0x5c, 0x90, 0x33, 0xe4, 0x7b, 0xcd,
    0x06, 0x4f, 0x88, 0x21, 0xd5, 0x6a, 0x1b, 0x77,
    0xf2, 0x39, 0xbc, 0x04, 0x6e, 0xa1, 0x53, 0xdc,
    0x87, 0x2e, 0x95, 0x40, 0x18, 0xe0, 0x7c, 0xb3,
    0x5f, 0xd1, 0x0c, 0x48, 0x93, 0x2a, 0x65, 0xfe,
    0x11, 0x84, 0x3d, 0xa6, 0x72, 0xcb, 0x59, 0x0e,
    0xd4, 0x8b, 0x1f, 0x76, 0xa2, 0x3c, 0xe7, 0x50,
    0x9d, 0x26, 0x6f, 0xb1, 0x44, 0xc8, 0x07, 0x8e,
    0x31, 0xfa, 0x5a, 0xc3, 0x69, 0x14, 0xab, 0x7d,
    0xe2, 0x4c, 0x97, 0x20, 0x5e, 0xb9, 0x03, 0x68,
    0xdf, 0x92, 0x1d, 0x45, 0x80, 0x36, 0xcc, 0x71,
    0x0f, 0xa8, 0x53, 0x1a, 0xe5, 0x79, 0x2d, 0xb6,
    0x60, 0x4e, 0x9b, 0xf0, 0x25, 0x8c, 0x17, 0x6b,
    0xc4, 0x3f, 0x88, 0x01, 0x5c, 0xd7, 0xaa, 0x42,
    0xba, 0x27, 0x6d, 0x91, 0x38, 0xfe, 0x43, 0x0b,
    0x75, 0xd0, 0x19, 0xa4, 0x5b, 0xe8, 0x2c, 0x83,
    0x1e, 0x96, 0x4a, 0xc1, 0x7e, 0x30, 0xf5, 0x49,
    0x8d, 0x22, 0xbd, 0x64, 0x0d, 0x51, 0x9a, 0xe3,
    0x3b, 0xab, 0x70, 0x15, 0xca, 0x5f, 0x08, 0xd6,
    0x47, 0x89, 0x1c, 0xb4, 0x6c, 0x2b, 0xef, 0x73,
    0xa0, 0x35, 0x7a, 0xc6, 0x12, 0x8f, 0x4b, 0xd8,
    0x66, 0xf8, 0x23, 0x90, 0x3d, 0xbe, 0x58, 0x04,
    0xe1, 0x7b, 0x29, 0x94, 0x40, 0xcd, 0x16, 0x6a,
    0xb7, 0x02, 0x4f, 0x8a, 0xd3, 0x57, 0x1a, 0x85,
    0x3c, 0x78, 0xec, 0x13, 0xa9, 0x5e, 0x21, 0xbd,
    0x67, 0xf4, 0x0e, 0x9c, 0x32, 0x74, 0xc0, 0x4d,
    0x8e, 0x2a, 0xb0, 0x69, 0x15, 0xda, 0x3e, 0x87,
    0x52, 0x1f, 0x93, 0xae, 0x46, 0xcc, 0x7d, 0x0a,
    0xe6, 0x28, 0xb5, 0x61, 0x39, 0x80, 0xf1, 0x4e,
    0xa3, 0x1b, 0x55, 0xd9, 0x07, 0x6e, 0xc5, 0x8c
};

// Word padding array
//
// These strings live in the .rdata section of the binary.
// They are plain English text, very predictable, very
// low entropy. The more words you add, the more they
// dilute the high-entropy shellcode bytes.
//
// In production: use a list of 5000-10000 unique words.
// Red Siege used ~7500 words to bring compression from
// 37.8% to 98.9% (near-zero entropy signal for the loader).
const char* g_WordPadding[] = {
    "abandoned","ability","absolute","academic","accepted",
    "accident","according","accurate","achieve","acknowledge",
    "acquire","activity","actually","addition","adequate",
    "adjust","administration","advance","advantage","adventure",
    "advice","agency","agreement","alternative","analysis",
    "ancient","another","approach","appropriate","approximately",
    "architecture","argument","arrangement","assistance","associated",
    "available","balance","because","beginning","behavior",
    "believe","benefit","building","business","calculate",
    "campaign","capacity","capital","category","certainly",
    "challenge","character","chemical","children","circumstance",
    "classify","collection","combination","committee","community",
    "company","comparison","completely","component","concentrate",
    "condition","conference","connect","consider","continue",
    "contract","control","corporate","correct","council",
    "country","created","cultural","damage","decision",
    "department","describe","determine","develop","difference",
    "difficult","direction","discipline","discover","discussion",
    "distinct","document","economic","education","effective",
    "efficiency","election","element","emphasis","employee",
    "encourage","environment","especially","essential","establish",
    "evaluate","evidence","examine","example","excellent",
    "experience","explain","express","extend","external",
    "facility","familiar","feature","finance","flexible",
    "following","foreign","forward","frequency","function",
    "general","generate","government","guidance","happen",
    "hardware","identify","implement","important","increase",
    "individual","industry","information","initial","initiative",
    "interest","internal","introduce","investment","language",
    "leadership","location","management","marketing","material",
    "measure","medical","meeting","mention","minister",
    "ministry","movement","national","necessary","network",
    "objective","opportunity","organization","original","particular",
    "payment","performance","physical","planning","political",
    "position","practice","pressure","previous","primary",
    "principle","probably","process","produce","professional",
    "project","property","provide","quality","question",
    "receive","recognize","recommend","reference","regional",
    "relation","release","remember","replace","research",
    "resource","responsibility","response","results","security",
    "serious","service","software","specific","standard",
    "strategy","structure","student","support","surface",
    "system","technical","technology","together","training",
    "transfer","understand","university","various","whether",
    "without","working","yesterday","yourself","already",
    "available","beautiful","carefully","complete","correct",
    "decision","economic","education","effective","establish",
    "evidence","example","excellent","experience","explain",
    "express","external","function","general","government",
    "express","external","function","general","government"

};

int main(void) {
    // 1. Shellcode entropy alone 
    double sc_entropy = CalculateEntropy(
        g_EncryptedShellcode,
        sizeof(g_EncryptedShellcode)
    );
    printf("[shellcode]  entropy = %.4f / 8.0\n", sc_entropy);
    printf("             --> High. AV threshold is ~7.2.\n");
    printf("             --> Flagged as encrypted/packed.\n\n");

    // 2. Word padding entropy alone 
    // Flatten the word array into a byte buffer for measurement.
    uint8_t wordBuf[8192] = { 0 };
    size_t  wordLen = 0;

    for (size_t i = 0; i < sizeof(g_WordPadding) / sizeof(g_WordPadding[0]); i++) {
        const char* w = g_WordPadding[i];
        size_t      len = strlen(w);
        if (wordLen + len >= sizeof(wordBuf))
            break;
        memcpy(wordBuf + wordLen, w, len);
        wordLen += len;
    }

    double word_entropy = CalculateEntropy(wordBuf, wordLen);
    printf("[word pad]   entropy = %.4f / 8.0\n", word_entropy);
    printf("             --> Low. Predictable English text.\n");
    printf("             --> This is what we are adding to the binary.\n\n");

    // 3. Combined entropy 
    // Simulates what AV sees when scanning the whole binary:
    // shellcode bytes + word padding bytes mixed together.
    size_t   combined_size = sizeof(g_EncryptedShellcode) + wordLen;
    uint8_t* pCombined = (uint8_t*)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, combined_size
    );

    if (!pCombined) {
        printf("[-] HeapAlloc failed\n");
        return 1;
    }

    memcpy(pCombined, g_EncryptedShellcode, sizeof(g_EncryptedShellcode));
    memcpy(pCombined + sizeof(g_EncryptedShellcode), wordBuf, wordLen);

    double combined_entropy = CalculateEntropy(pCombined, combined_size);
    printf("[combined]   entropy = %.4f / 8.0\n", combined_entropy);
    printf("             --> Lower than shellcode alone.\n");
    printf("             --> The more words you add, the lower it goes.\n\n");

    HeapFree(GetProcessHeap(), 0, pCombined);

    // --- 4. Summary ---
    printf(" Summary\n");
    printf(" Shellcode alone:  %.4f\n", sc_entropy);
    printf(" After word pad:   %.4f  (%.4f reduction)\n",
        combined_entropy, sc_entropy - combined_entropy);
    printf("\n");

    return 0;
}
