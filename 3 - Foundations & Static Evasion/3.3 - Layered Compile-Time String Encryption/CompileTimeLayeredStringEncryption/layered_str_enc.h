// =============================================================================
// Compile-time layered string encryption, extracted from Cloakwork 2.0
//
// Drop-in, single-header, no other files required.
// Original library: Cloakwork 2.0 by Helzky (UC)
//
// QUICK START
// -----------
//   const char* url = LAYERED_STR_ENC("https://api.example.com");
//   const char* key = LAYERED_STR_ENC("sk-prod-ABC123");
//   puts(url);

// =============================================================================

#ifndef LAYERED_STR_ENC_H
#define LAYERED_STR_ENC_H


#if defined(_MSVC_LANG)
#if _MSVC_LANG < 202002L
#error "LAYERED_STR_ENC.h requires C++20  (/std:c++20)"
#endif
#elif defined(__cplusplus)
#if __cplusplus < 202002L
#error "LAYERED_STR_ENC.h requires C++20  (-std=c++20)"
#endif
#endif

// ---------------------------------------------------------------------------
// Includes
// ---------------------------------------------------------------------------
#include <array>
#include <atomic>
#include <mutex>
#include <cstdint>
#include <cstddef>
#include <bit>          // std::rotl / std::rotr  (C++20)

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <intrin.h>   // __rdtsc
#endif

// ---------------------------------------------------------------------------
// Compiler helpers
// ---------------------------------------------------------------------------
#ifdef _MSC_VER
#  define CWL_FORCEINLINE  __forceinline
#  define CWL_BARRIER()    _ReadWriteBarrier()
#  pragma warning(push)
#  pragma warning(disable: 4244 4267)
#elif defined(__GNUC__) || defined(__clang__)
#  define CWL_FORCEINLINE  __attribute__((always_inline)) inline
#  define CWL_BARRIER()    asm volatile("" ::: "memory")
#else
#  define CWL_FORCEINLINE  inline
#  define CWL_BARRIER()    static_cast<void>(0)
#endif

// =============================================================================
// SECTION 1 — Compile-time pseudo-random number generator
// =============================================================================
namespace cwl_detail {

    // One LCG step — Numerical Recipes constants, pure constexpr.
    template<uint32_t S>
    struct lcg {
        static constexpr uint32_t value = S * 1664525u + 1013904223u;
    };

    // Three chained steps from one seed — always three distinct values.
    template<uint32_t Seed>
    struct lcg3 {
        static constexpr uint32_t step1 = lcg<Seed>::value;
        static constexpr uint32_t step2 = lcg<step1>::value;
        static constexpr uint32_t step3 = lcg<step2>::value;
    };

} // namespace cwl_detail

// CWL_KEYS_(c) expands to three comma-separated uint8_t literals in [1,255].
// __COUNTER__ advances once per LAYERED_STR_ENC expansion — every call site
// therefore gets a fresh, unique seed with no __LINE__ involved.
#define CWL_KEYS_(c)                                                        \
    static_cast<uint8_t>(1u + cwl_detail::lcg3<                            \
        (static_cast<uint32_t>(c) * 2654435761u)>::step1 % 255u),          \
    static_cast<uint8_t>(1u + cwl_detail::lcg3<                            \
        (static_cast<uint32_t>(c) * 2654435761u)>::step2 % 255u),          \
    static_cast<uint8_t>(1u + cwl_detail::lcg3<                            \
        (static_cast<uint32_t>(c) * 2654435761u)>::step3 % 255u)

// =============================================================================
// SECTION 2 — Runtime entropy (unique per execution, used by morph())
// =============================================================================
namespace cwl_detail {

    inline uint64_t rt_seed() noexcept {
        uint64_t e = 0;
#ifdef _WIN32
        e ^= static_cast<uint64_t>(__rdtsc());
        e ^= static_cast<uint64_t>(GetCurrentProcessId()) << 32u;
        e ^= static_cast<uint64_t>(GetCurrentThreadId());
        volatile char sv = 0;
        e ^= reinterpret_cast<uint64_t>(&sv);
        LARGE_INTEGER pc; QueryPerformanceCounter(&pc);
        e ^= static_cast<uint64_t>(pc.QuadPart);
#else
        volatile char sv = 0;
        e ^= reinterpret_cast<uint64_t>(&sv);
        e ^= reinterpret_cast<uint64_t>(&e);
#endif
        // Finalise with Knuth multiplicative hash
        e ^= std::rotl(e, 31u);   e *= 0x9e3779b97f4a7c15ULL;
        e ^= e >> 27u;             e *= 0x94d049bb133111ebULL;
        e ^= e >> 31u;
        return e;
    }

    // xorshift64* — seeded once per thread via thread_local
    inline uint64_t rt_entropy() noexcept {
        thread_local uint64_t s = rt_seed();
        s ^= s >> 12u; s ^= s << 25u; s ^= s >> 27u;
        return s * 0x2545F4914F6CDD1DULL;
    }

} // namespace cwl_detail

// =============================================================================
// SECTION 3 — layered_encrypted_string<N, K1, K2, K3>
//
// Encryption pipeline (applied to each character at COMPILE TIME):
//
//   Layer 1  :  t  =  c  XOR (K1 + i)
//   Layer 2  :  t  =  rotl(t, (i%7)+1)  XOR K2
//   Layer 3  :  t ^=  (i*i + i) XOR K3
//
// Decryption reverses the three layers at runtime.
//
// morph() — called on every get() — re-encrypts then immediately re-decrypts
// the buffer every 10 accesses.  A memory dump between two accesses may show
// the ciphertext rather than the plaintext, complicating live analysis.
// =============================================================================
namespace cwl {

    template<size_t N, uint8_t K1, uint8_t K2, uint8_t K3>
    class layered_encrypted_string {
    private:
        std::array<char, N>           data;
        mutable std::atomic<bool>     decrypted{ false };
        mutable std::atomic<uint32_t> access_count{ 0u };
        mutable std::mutex            mtx;

        // Compile-time encryption ----------------------------------------
        static constexpr char enc_char(char c, size_t i) noexcept {
            char t = c ^ static_cast<char>(K1 + static_cast<uint8_t>(i));
            t = static_cast<char>(
                std::rotl(static_cast<uint8_t>(t),
                    static_cast<int>((i % 7u) + 1u)));
            t ^= static_cast<char>(K2);
            t ^= static_cast<char>(
                static_cast<uint8_t>((i * i + i) ^ static_cast<size_t>(K3)));
            return t;
        }

        // Runtime decrypt (reverses enc_char layer by layer) ---------------
        CWL_FORCEINLINE void dec_impl() const {
            if (decrypted.load(std::memory_order_acquire)) return;
            std::lock_guard<std::mutex> lk(mtx);
            if (decrypted.load(std::memory_order_relaxed)) return;

            auto& d = const_cast<std::array<char, N>&>(data);
            for (size_t i = 0; i < N; ++i) {
                char t = d[i];
                // Undo layer 3
                t ^= static_cast<char>(
                    static_cast<uint8_t>((i * i + i) ^ static_cast<size_t>(K3)));
                // Undo layer 2
                t ^= static_cast<char>(K2);
                t = static_cast<char>(
                    std::rotr(static_cast<uint8_t>(t),
                        static_cast<int>((i % 7u) + 1u)));
                // Undo layer 1
                t ^= static_cast<char>(K1 + static_cast<uint8_t>(i));
                d[i] = t;
            }
            decrypted.store(true, std::memory_order_release);
        }

        // Runtime re-encrypt -----------------------------------------------
        CWL_FORCEINLINE void enc_impl() const {
            if (!decrypted.load(std::memory_order_acquire)) return;
            std::lock_guard<std::mutex> lk(mtx);
            if (!decrypted.load(std::memory_order_relaxed)) return;

            auto& d = const_cast<std::array<char, N>&>(data);
            for (size_t i = 0; i < N; ++i)
                d[i] = enc_char(d[i], i);

            decrypted.store(false, std::memory_order_release);
        }

        // Polymorphic morph — re-encrypt/decrypt every 10 accesses ----------
        CWL_FORCEINLINE void morph() const noexcept {
            uint32_t cnt = access_count.fetch_add(1u, std::memory_order_relaxed);
            if ((cnt % 10u) == 0u &&
                decrypted.load(std::memory_order_relaxed)) {
                enc_impl();
                dec_impl();
            }
        }

    public:
        // Constructor — enc_char pack-expansion evaluated at compile time ----
        template<size_t... I>
        constexpr layered_encrypted_string(const char(&s)[N],
            std::index_sequence<I...>) noexcept
            : data{ enc_char(s[I], I)... }
            , decrypted(false)
            , access_count(0u)
        {
        }

        constexpr explicit layered_encrypted_string(const char(&s)[N]) noexcept
            : layered_encrypted_string(s, std::make_index_sequence<N>{})
        {
        }

        // Non-copyable
        layered_encrypted_string(const layered_encrypted_string&) = delete;
        layered_encrypted_string& operator=(const layered_encrypted_string&) = delete;

        // Access -------------------------------------------------------------
        CWL_FORCEINLINE const char* get() const {
            dec_impl();
            CWL_BARRIER();
            morph();
            return data.data();
        }

        CWL_FORCEINLINE operator const char* () const { return get(); }

        // Destructor — leave buffer encrypted --------------------------------
        ~layered_encrypted_string() { enc_impl(); }
    };
} // namespace cwl

#define MACRO_LAYERED_STR_ENC(s)                                                        \
    ([]() -> const char* {                                                       \
        static cwl::layered_encrypted_string<sizeof(s), CWL_KEYS_(__COUNTER__)>     \
            _cwl_inst(s);                                                        \
        return _cwl_inst.get();                                                  \
    }())

// ---------------------------------------------------------------------------
#ifdef _MSC_VER
#  pragma warning(pop)
#endif

#endif // LAYERED_STR_ENC_H

// =============================================================================
// USAGE EXAMPLES
// =============================================================================
//
//  #include <cstdio>
//  #include "LAYERED_STR_ENC.h"
//
//  int main() {
//      // Basic — returns const char*, decrypts on first access
//      const char* url = LAYERED_STR_ENC("https://api.example.com/v2");
//      const char* key = LAYERED_STR_ENC("sk-prod-SECRET");
//      printf("URL : %s\n", url);
//      printf("Key : %s\n", key);
//
//      // Inline use — works anywhere a const char* is accepted
//      puts(LAYERED_STR_ENC("Loading complete."));
//
//      // Each call site creates its own static with independent keys.
//      // After every 10 reads, morph() cycles the buffer through
//      // encrypt -> decrypt, so live memory dumps see ciphertext.
//      for (int i = 0; i < 25; ++i)
//          puts(LAYERED_STR_ENC("polled string"));
//
//      return 0;
//  }
//
// =============================================================================