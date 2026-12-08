#include <array>
#include <atomic>
#include <mutex>
#include <cstdint>

template<size_t N, uint8_t Key1 = 0x4B, uint8_t Key2 = 0x7F>
class EncryptedString {
private:
    std::array<char, N> data;
    mutable std::atomic<bool> decrypted{ false };
    mutable std::mutex mutex;

    // Same key derivation per character position
    static constexpr char key_for(size_t i) {
        return (Key1 + (char)i) ^ (Key2 - (char)(i * 3)) ^ (char)((i * i) ^ 0x5A);
    }

    // Encrypt/decrypt are identical (XOR is its own inverse)
    void crypt() const {
        auto& buf = const_cast<std::array<char, N>&>(data);
        for (size_t i = 0; i < N; ++i)
            buf[i] ^= key_for(i);
    }

public:
    // Compile-time encryption via index_sequence pack expansion
    template<size_t... I>
    constexpr EncryptedString(const char(&str)[N], std::index_sequence<I...>)
        : data{ (str[I] ^ key_for(I))... } {
    }

    constexpr EncryptedString(const char(&str)[N])
        : EncryptedString(str, std::make_index_sequence<N>{}) {
    }

    const char* get() const {
        if (!decrypted.load()) {
            std::lock_guard lock(mutex);
            if (!decrypted.load()) {  // double-checked locking
                crypt();
                decrypted.store(true);
            }
        }
        return data.data();
    }

    operator const char* () const { return get(); }

    ~EncryptedString() {
        if (decrypted.load()) {
            crypt();  // re-encrypt on destruction
            decrypted.store(false);
        }
    }
};

// Deduction guide
template<size_t N>
EncryptedString(const char(&)[N]) -> EncryptedString<N>;

// Macro for static storage (so it lives long enough to use the pointer)
#define ENC_STR(s) []() -> const char* { \
    static EncryptedString enc(s); \
    return enc.get(); \
}()