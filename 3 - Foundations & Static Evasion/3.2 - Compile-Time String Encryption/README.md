# 📘 3.2 — Criptografia de Strings com XOR em Tempo de Compilação — Nível Iniciante

> **Objetivo:** Entender como esconder strings em **tempo de compilação** (não em runtime), usando `constexpr` e templates em C++17. Vamos explicar o conceito, a lógica, o código completo (linha por linha), e como compilar e testar. Escrito para quem nunca programou em C++ moderno.

---

## 🧩 1. O Conceito (com suas palavras)

Quando você escreve uma string no código C++, como `"Hello, World!"`, o compilador coloca essa string **em texto claro** dentro do executável (na seção `.rdata`). Se alguém rodar `strings` no `.exe`, vai ver `"Hello, World!"`.

A **criptografia em tempo de compilação** é uma técnica para **esconder** essas strings **antes** que o executável seja gerado. Em vez de o programa descriptografar a string em runtime (como no XOR em runtime), o **próprio compilador** faz a criptografia durante a compilação. O resultado é que o `.exe` contém apenas os **bytes cifrados** — o texto original **nunca** existe em disco.

**Por que isso é melhor que o XOR em runtime?**
Porque o texto original **nunca** aparece no binário. No XOR em runtime, o literal `"Hello, World!"` ainda está no `.rdata` (o compilador o coloca lá antes de o programa rodar). Na criptografia em tempo de compilação, o compilador **avalia a função de criptografia** e grava apenas o resultado cifrado.

**Analogia:** Imagine que você quer enviar uma carta com uma mensagem secreta. No XOR em runtime, você escreve a mensagem em texto claro no papel, e depois passa uma tinta invisível por cima (mas a mensagem original ainda está lá). Na criptografia em tempo de compilação, você **já escreve a carta com a tinta invisível** — a mensagem original nunca é escrita em texto claro.

---

## 🧠 2. A Lógica: Como o `constexpr` e os Templates Funcionam (Passo a Passo)

### 2.1 O `constexpr`

O `constexpr` instrui o compilador a **avaliar** uma função ou construtor **em tempo de compilação**, não em runtime. Quando você chama uma função `constexpr` com argumentos conhecidos em tempo de compilação (como uma string literal), o compilador **executa** a função durante a compilação e substitui a chamada pelo resultado.

**Exemplo:**
```cpp
constexpr int square(int x) { return x * x; }
constexpr int y = square(5); // o compilador calcula y = 25 em tempo de compilação
```

### 2.2 O `std::index_sequence`

O `std::index_sequence<N>` gera uma sequência de inteiros em tempo de compilação: `0, 1, 2, ..., N-1`. Combinado com um template variádico e expansão de pack (`...`), o compilador aplica uma operação a **todos os índices simultaneamente**.

**Exemplo:**
```cpp
template<size_t... I>
void f(std::index_sequence<I...>) {
    ((std::cout << I << " "), ...); // imprime 0 1 2 ...
}
f(std::make_index_sequence<3>{}); // imprime: 0 1 2
```

### 2.3 A Classe `EncryptedString<N, Key1, Key2>`

A classe `EncryptedString` usa `constexpr` e `std::index_sequence` para criptografar a string em tempo de compilação. O texto cifrado é armazenado em um `std::array<char, N>`. Quando o programa chama `get()`, a string é descriptografada em runtime (uma única vez) e retornada como `const char*`. Quando o objeto é destruído, a string é **re-criptografada** para minimizar o tempo em que o texto puro existe em memória.

**Membros da classe:**
- `data` (`std::array<char, N>`): guarda o texto cifrado em tempo de compilação; vira texto puro após o primeiro `get()`.
- `decrypted` (`mutable std::atomic<bool>`): indica se `data` está em texto puro. `mutable` permite alterar mesmo em objetos `const`.
- `mutex` (`mutable std::mutex`): protege a primeira descriptografia. `mutable` porque `std::mutex` não é compatível com `constexpr`.

---

## 💻 3. O Código Completo (Linha por Linha)

Aqui está o código completo do curso (o `compile_time_xor.cpp`). Ele tem a classe `EncryptedString`, a macro `ENC_STR`, e a `main` que testa tudo.

```cpp
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <utility>

// ============================================================
// Classe EncryptedString
// Criptografa strings em tempo de compilação usando XOR.
// ============================================================
template<size_t N, unsigned char Key1 = 0x4B, unsigned char Key2 = 0x7F>
class EncryptedString
{
public:
    // 1. Construtor público: recebe a string literal e delega para o
    //    construtor com index_sequence.
    constexpr EncryptedString(const char(&str)[N])
        : EncryptedString(str, std::make_index_sequence<N>{})
    {
    }

    // 2. Construtor de tempo de compilação: aplica XOR a cada byte.
    template<size_t... I>
    constexpr EncryptedString(const char(&str)[N], std::index_sequence<I...>)
        : data{ (str[I] ^ key_for(I))... }  // <-- pack expansion: aplica XOR em cada índice
    {
    }

    // 3. Retorna a string descriptografada (com double-checked locking).
    const char* get() const
    {
        if (!decrypted.load())  // checagem externa (sem lock)
        {
            std::lock_guard<std::mutex> lock(mutex);  // adquire o lock
            if (!decrypted.load())  // checagem interna (trata corrida)
            {
                crypt();  // descriptografa
                decrypted.store(true);
            }
        }
        return data.data();  // retorna o ponteiro para a string
    }

    // 4. Destrutor: re-criptografa a string antes de destruir o objeto.
    ~EncryptedString()
    {
        if (decrypted.load())
        {
            crypt();  // re-criptografa
        }
    }

private:
    // 5. Deriva a chave para o índice i (em tempo de compilação).
    static constexpr unsigned char key_for(size_t i)
    {
        return static_cast<unsigned char>(
            (Key1 + (char)i) ^ (Key2 - (char)(i * 3)) ^ (char)((i * i) ^ 0x5A)
        );
    }

    // 6. Aplica XOR in-place (tanto criptografa quanto descriptografa).
    void crypt() const
    {
        auto* p = const_cast<char*>(data.data());
        for (size_t i = 0; i < N; ++i)
        {
            p[i] ^= key_for(i);
        }
    }

    // 7. Membro de dados.
    std::array<char, N> data;
    mutable std::atomic<bool> decrypted{ false };
    mutable std::mutex mutex;
};

// ============================================================
// Guia de dedução (CTAD) — permite EncryptedString enc("hello")
// sem precisar especificar <6>.
// ============================================================
template<size_t N>
EncryptedString(const char(&)[N]) -> EncryptedString<N>;

// ============================================================
// Macro ENC_STR: cria um EncryptedString estático e retorna o char*.
// ============================================================
#define ENC_STR(s) []() -> const char* { \
    static EncryptedString enc(s); \
    return enc.get(); \
}()

// ============================================================
// main: testa a macro ENC_STR.
// ============================================================
int main()
{
    const char* secret = ENC_STR("Hello, World!");

    std::cout << "Decrypted: " << secret << "\n";

    return 0;
}
```

**O que cada linha faz (detalhado):**

**Parte 1 — Construtor público:**
- `constexpr EncryptedString(const char(&str)[N])` → declara o construtor que recebe uma string literal (array de `char` de tamanho `N`). O `constexpr` diz ao compilador para avaliar em tempo de compilação.
- `: EncryptedString(str, std::make_index_sequence<N>{})` → delega para o construtor com `index_sequence`.

**Parte 2 — Construtor de tempo de compilação:**
- `template<size_t... I> constexpr EncryptedString(const char(&str)[N], std::index_sequence<I...>)` → declara o construtor que recebe a string e uma `index_sequence` (que contém os índices `0, 1, ..., N-1`).
- `: data{ (str[I] ^ key_for(I))... }` → inicializa `data` com o resultado da expansão de pack. Para cada `I`, aplica `str[I] ^ key_for(I)`. O `...` expande para todos os índices.

**Parte 3 — `get()`:**
- `if (!decrypted.load())` → checagem externa. Se já estiver descriptografado, retorna direto.
- `std::lock_guard<std::mutex> lock(mutex);` → adquire o mutex.
- `if (!decrypted.load())` → checagem interna. Se outra thread já descriptografou, não faz nada.
- `crypt();` → descriptografa.
- `decrypted.store(true);` → marca como descriptografado.
- `return data.data();` → retorna o ponteiro para a string.

**Parte 4 — Destrutor:**
- `~EncryptedString()` → destrutor.
- `if (decrypted.load())` → se estava descriptografado.
- `crypt();` → re-criptografa.

**Parte 5 — `key_for(i)`:**
- `static constexpr unsigned char key_for(size_t i)` → declara a função `constexpr` que deriva a chave.
- `(Key1 + (char)i) ^ (Key2 - (char)(i * 3)) ^ (char)((i * i) ^ 0x5A)` → a fórmula. A chave muda para cada posição `i`.

**Parte 6 — `crypt()`:**
- `auto* p = const_cast<char*>(data.data());` → obtém o ponteiro para o array (sem `const`).
- `for (size_t i = 0; i < N; ++i)` → percorre cada byte.
- `p[i] ^= key_for(i);` → aplica XOR.

**Parte 7 — Membros de dados:**
- `std::array<char, N> data;` → o array que guarda a string (cifrada ou pura).
- `mutable std::atomic<bool> decrypted{ false };` → a flag atômica. `mutable` permite alterar em `const`.
- `mutable std::mutex mutex;` → o mutex.

**Parte 8 — CTAD:**
- `template<size_t N> EncryptedString(const char(&)[N]) -> EncryptedString<N>;` → guia de dedução. Permite `EncryptedString enc("hello")` sem `<6>`.

**Parte 9 — Macro `ENC_STR`:**
- `#define ENC_STR(s) []() -> const char* { static EncryptedString enc(s); return enc.get(); }()` → cria um `EncryptedString` estático dentro de uma lambda, e retorna o `char*`. O `static` é crucial para o objeto não ser destruído ao sair da lambda.

**Parte 10 — `main`:**
- `const char* secret = ENC_STR("Hello, World!");` → usa a macro.
- `std::cout << "Decrypted: " << secret << "\n";` → imprime.
- `return 0;` → termina.

---

## 🛠️ 4. Como Compilar e Rodar

Você precisa de um compilador C++17 (g++ ou Visual Studio 2019+).

**Opção A — Com g++ (MinGW no Windows):**
```bash
g++ -std=c++17 compile_time_xor.cpp -o compile_time_xor.exe
./compile_time_xor.exe
```

**Opção B — Com Visual Studio (Developer Command Prompt):**
```bash
cl /EHsc /std:c++17 compile_time_xor.cpp
compile_time_xor.exe
```

**O que esperar na saída:**
```
Decrypted: Hello, World!
```

---

## 🔬 5. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código com `-std=c++17` (ou `/std:c++17`).
2. **Rode** o programa. Anote a saída (`Decrypted: Hello, World!`).
3. **Abra o `.exe` no HxD** (editor hexadecimal) e procure pelo texto `"Hello, World!"`. **O texto não deve estar lá** (porque foi cifrado em tempo de compilação).
4. **Procure pelos bytes cifrados** (você pode usar o `PrintHex` do exercício 3.1 para ver os bytes). Eles devem estar no `.rdata`.
5. **Abra o `.exe` no x64dbg** e coloque um breakpoint em `crypt()` (a função que descriptografa). Rode o programa. Quando o breakpoint disparar, olhe a memória de `data` — o texto puro estará lá.
6. **Conclusão:** Se o texto **não** está no `.exe`, mas **está** na memória após `crypt()`, você **entendeu** a diferença entre ofuscação estática e runtime.

---

## ⚠️ 6. O Que Pode Dar Errado (e Como Corrigir)

- **Erro de compilação:** `constexpr` não é suportado → use `-std=c++17` (ou `/std:c++17`).
- **O texto ainda aparece no `.exe`:** você usou a macro `ENC_STR`? Se sim, o texto **não** deve aparecer. Verifique se o compilador está avaliando o `constexpr` (build de release, não debug).
- **O texto puro aparece na memória:** isso é **esperado**. A técnica **não** protege contra análise dinâmica (debugger, memory scanner).
- **O EDR vê:** a técnica **elimina** strings em texto claro do `.exe`, mas **não** protege contra análise dinâmica. O EDR pode detectar o **padrão do loop** de XOR (um loop que percorre um buffer e aplica XOR a cada byte) e a **chave** (se armazenada no binário). A técnica é **ofuscação estática**, não segurança.

---

## 📚 7. Para Ir Além (O Que Estudar Depois)

- **XOR em runtime:** estude a técnica do módulo 3.1 (ofuscar em runtime, não em tempo de compilação).
- **Criptografia AES:** estude como usar AES (com OpenSSL ou BCrypt) para criptografar strings com uma chave mais forte.
- **Strings de pilha (stack strings):** estude como construir strings **na pilha** (byte a byte) em tempo de execução, sem armazenar o literal no binário.
- **Hash de strings:** estude como usar hashes (ex: DJB2) para comparar strings sem armazenar o texto original.
- **YARA e detecção:** estude como as regras YARA detectam padrões de XOR e como **strip** (remover símbolos) o binário.

