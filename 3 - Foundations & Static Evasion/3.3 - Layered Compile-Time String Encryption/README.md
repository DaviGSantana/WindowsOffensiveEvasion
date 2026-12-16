# 📘 3.3 — Criptografia Polimórfica de Strings em Camadas — Nível Iniciante

> **Objetivo:** Entender como funciona a criptografia de strings em **três camadas** (XOR + rotação + quadrática) em tempo de compilação, com chaves únicas por string, e com **morphing** em runtime. Vamos explicar o conceito, a lógica, os trechos essenciais do código, e como testar. O código completo está no seu repositório, e aqui explicamos só as partes que importam.

---

## 🧩 1. O Conceito (com suas palavras)

No módulo 3.1, você viu o **XOR em runtime** (o texto original ainda está no `.exe`, mas é cifrado antes de usar). No módulo 3.2, você viu o **XOR em tempo de compilação** (o texto original **nunca** está no `.exe`; o compilador cifra antes de gerar o binário).

Agora, o módulo 3.3 vai **além**: em vez de **uma** camada de cifragem (XOR), ele usa **três** camadas (XOR + rotação de bits + transformação quadrática). E, em runtime, ele **muta** a string a cada 10 acessos (re-cifra e decifra de novo) para dificultar **dumps de memória**.

**Por que isso é melhor?**
Porque, com uma camada de XOR, um analista pode quebrar a cifra por **análise de frequência** (procurar padrões repetidos). Com **três camadas**, cada byte é transformado de forma não linear, e a chave **muda para cada posição** (via LCG + `__COUNTER__`). Isso eleva muito o custo da análise estática.

**Analogia:** Imagine que você quer esconder uma mensagem. No XOR simples, você troca cada letra por outra (regra fixa). Nas três camadas, você troca a letra, **rotaciona os bits**, e **aplica uma fórmula quadrática** — tudo dependendo da posição da letra. É muito mais difícil de desfazer.

---

## 🧠 2. A Lógica (Passo a Passo)

O sistema tem **quatro partes**:

### 2.1 Geração de Chaves (LCG + `__COUNTER__`)

O compilador gera **três chaves** (`K1`, `K2`, `K3`) **únicas para cada string**. Isso é feito com um **LCG (Linear Congruential Generator)**, semeado pela macro `__COUNTER__`.

- `__COUNTER__` incrementa a cada uso. Cada chamada ao macro de criptografia gera uma semente diferente.
- O LCG gera três valores (a partir da semente): `step1`, `step2`, `step3`.
- `K1 = step1 & 0xFF`, `K2 = step2 & 0xFF`, `K3 = step3 & 0xFF`.

**Por que isso importa:** se todas as strings usassem a mesma chave, um analista poderia correlacionar os bytes cifrados. Com chaves únicas por string, cada string é uma "ilha" independente.

### 2.2 Criptografia em Três Camadas (o "Pipeline")

Para cada caractere `c` na posição `i`:

| Camada | Operação | Fórmula |
| :--- | :--- | :--- |
| **1** | XOR dinâmico | `t = c ^ (K1 + i)` |
| **2** | Rotação + XOR | `t = rotl(t, (i % 7) + 1) ^ K2` |
| **3** | Transformação quadrática | `t ^= (i * i + i) ^ K3` |

**O que cada camada faz:**
- **Camada 1:** XOR com `K1` deslocado pela posição. Quebra padrões repetitivos.
- **Camada 2:** Rotaciona os bits para a esquerda por `(i % 7) + 1` posições, e aplica XOR com `K2`. A rotação depende da posição, então não é fixa.
- **Camada 3:** XOR com `(i * i + i) ^ K3`. O termo quadrático cresce de forma não linear.

### 2.3 Descriptografia Just-In-Time (JIT)

A string fica **cifrada no binário**. Só é descriptografada quando `.get()` é chamado (lazy initialization), de forma **thread-safe** (double-checked locking).

A descriptografia desfaz as camadas **na ordem inversa** (3 → 2 → 1):

```cpp
t ^= (i * i + i) ^ K3;             // Desfaz a Camada 3
t ^= K2;                           // Desfaz o XOR da Camada 2
t = std::rotr(t, (i % 7) + 1);     // Desfaz a rotação da Camada 2
t ^= (K1 + i);                     // Desfaz a Camada 1
```

**Atenção:** `std::rotr` (rotação à direita) é o inverso exato de `std::rotl`. Por isso a ordem é: primeiro desfaz o XOR com `K2`, **depois** desrotaciona.

### 2.4 Morphing Polimórfico em Runtime

A cada **10 acessos** à string, o código **re-cifra** e **decifra** de novo. Isso reseta a "pegada" na memória e complica o debugging ao vivo.

```cpp
void morph() const noexcept {
    uint32_t cnt = access_count.fetch_add(1u);
    if ((cnt % 10u) == 0u) {
        enc_impl(); // Recriptografa o buffer
        dec_impl(); // Descriptografa de volta
    }
}
```

**Por que isso ajuda:** se um analista tira um snapshot da memória (dump) em momentos aleatórios, ele pode ver o buffer em um estado transitório, em vez de sempre encontrar o texto puro no mesmo endereço.

### 2.5 Limpeza de Segurança (Destrutor)

Quando o objeto sai de escopo, o destrutor chama `enc_impl()`, deixando o buffer **cifrado** antes de ser liberado. Isso minimiza a janela de exposição do texto puro.

---

## 💻 3. O Código (Trechos Essenciais)

O código completo está no seu repositório. Aqui estão os **trechos que importam**, explicados linha por linha.

### 3.1 A Classe `layered_encrypted_string`

```cpp
template<size_t N, uint32_t Seed>
class layered_encrypted_string
{
public:
    constexpr layered_encrypted_string(const char(&str)[N])
        : data{ encrypt_all(str, std::make_index_sequence<N>{}) }
    {
    }

    const char* get() const
    {
        if (!decrypted.load()) {
            std::lock_guard<std::mutex> lock(mutex);
            if (!decrypted.load()) {
                dec_impl();
                decrypted.store(true);
            }
        }
        morph();  // <-- morphing a cada 10 acessos
        return data.data();
    }

    ~layered_encrypted_string() {
        enc_impl();  // <-- re-cifra no destrutor
    }

private:
    std::array<char, N> data;
    mutable std::atomic<bool> decrypted{ false };
    mutable std::mutex mutex;
    mutable std::atomic<uint32_t> access_count{ 0 };
};
```

**O que cada linha faz:**
- `template<size_t N, uint32_t Seed>` → a classe é um template: `N` é o tamanho da string, `Seed` é a semente do LCG.
- `constexpr layered_encrypted_string(const char(&str)[N])` → construtor `constexpr` que recebe a string literal e cifra em tempo de compilação.
- `data{ encrypt_all(str, std::make_index_sequence<N>{}) }` → inicializa `data` com o resultado da cifragem (pack expansion).
- `get()` → retorna a string descriptografada. Usa double-checked locking.
- `morph()` → chama o morphing a cada 10 acessos.
- `~layered_encrypted_string()` → destrutor que re-cifra.

### 3.2 A Função `encrypt_byte` (Três Camadas)

```cpp
static constexpr char encrypt_byte(char c, size_t i, uint8_t K1, uint8_t K2, uint8_t K3)
{
    // Camada 1: XOR dinâmico
    char t = c ^ static_cast<char>(K1 + i);

    // Camada 2: Rotação de bits + XOR
    t = std::rotl(static_cast<uint8_t>(t), (i % 7) + 1) ^ K2;

    // Camada 3: Transformação quadrática
    t ^= (i * i + i) ^ K3;

    return t;
}
```

**O que cada linha faz:**
- `char t = c ^ static_cast<char>(K1 + i);` → Camada 1. XOR com `K1` deslocado pela posição.
- `t = std::rotl(static_cast<uint8_t>(t), (i % 7) + 1) ^ K2;` → Camada 2. Rotaciona os bits para a esquerda por `(i % 7) + 1`, e aplica XOR com `K2`.
- `t ^= (i * i + i) ^ K3;` → Camada 3. XOR com `(i * i + i) ^ K3`.

### 3.3 A Função `decrypt_byte` (Ordem Inversa)

```cpp
static constexpr char decrypt_byte(char c, size_t i, uint8_t K1, uint8_t K2, uint8_t K3)
{
    char t = c;

    // Desfaz a Camada 3
    t ^= (i * i + i) ^ K3;

    // Desfaz o XOR da Camada 2
    t ^= K2;

    // Desfaz a rotação da Camada 2
    t = std::rotr(static_cast<uint8_t>(t), (i % 7) + 1);

    // Desfaz a Camada 1
    t ^= (K1 + i);

    return t;
}
```

**O que cada linha faz:**
- `t ^= (i * i + i) ^ K3;` → desfaz a Camada 3.
- `t ^= K2;` → desfaz o XOR da Camada 2.
- `t = std::rotr(static_cast<uint8_t>(t), (i % 7) + 1);` → desfaz a rotação (rotação à direita).
- `t ^= (K1 + i);` → desfaz a Camada 1.

### 3.4 O Morphing

```cpp
void morph() const noexcept {
    uint32_t cnt = access_count.fetch_add(1u);
    if ((cnt % 10u) == 0u) {
        enc_impl(); // Recriptografa
        dec_impl(); // Descriptografa de volta
    }
}
```

**O que cada linha faz:**
- `access_count.fetch_add(1u)` → incrementa o contador de acessos (de forma atômica).
- `(cnt % 10u) == 0u` → a cada 10 acessos.
- `enc_impl()` → re-cifra o buffer na memória.
- `dec_impl()` → decifra de volta para texto puro.

---

## 🛠️ 4. Como Compilar e Rodar

Você precisa de um compilador C++20 (para `std::rotl` / `std::rotr`).

**Com g++ (MinGW):**
```bash
g++ -std=c++20 layered_xor.cpp -o layered_xor.exe
./layered_xor.exe
```

**Com Visual Studio (Developer Command Prompt):**
```bash
cl /EHsc /std:c++20 layered_xor.cpp
layered_xor.exe
```

**O que esperar:** o programa imprime a string descriptografada (ex: `Decrypted: Hello, World!`).

---

## 🔬 5. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código com `-std=c++20`.
2. **Rode** o programa. Anote a saída.
3. **Abra o `.exe` no HxD** e procure pelo texto `"Hello, World!"`. **Não deve estar lá** (foi cifrado em tempo de compilação).
4. **Abra o `.exe` no x64dbg** e coloque um breakpoint em `decrypt_byte` (ou na função que descriptografa). Rode o programa. Quando o breakpoint disparar, olhe a memória de `data` — o texto puro estará lá.
5. **Teste o morphing:** no x64dbg, observe o `access_count`. A cada 10 chamadas de `get()`, o buffer é re-cifrado e decifrado de novo. Você deve ver o buffer "piscar" entre cifrado e puro.
6. **Conclusão:** Se o texto **não** está no `.exe`, mas **está** na memória após `decrypt_byte`, e o buffer **pisca** a cada 10 acessos, você **entendeu** as três camadas e o morphing.

---

## ⚠️ 6. O Que Pode Dar Errado (e Como Corrigir)

- **Erro de compilação:** `std::rotl` / `std::rotr` não definidos → use `-std=c++20` (ou `/std:c++20`).
- **O texto ainda aparece no `.exe`:** você usou o literal no código? Use a macro `ENC_STR` (que cria o objeto `layered_encrypted_string`).
- **O texto puro aparece na memória:** isso é **esperado**. A técnica **não** protege contra análise dinâmica (debugger, memory scanner). O morphing só dificulta, não impede.
- **O EDR vê:** a técnica **elimina** strings em texto claro do `.exe`, mas **não** protege contra análise dinâmica. O EDR pode detectar o **padrão do loop** de XOR/rotação e a **chave** (se armazenada no binário). A técnica é **ofuscação em profundidade**, não segurança.

---

## 📚 7. Para Ir Além (O Que Estudar Depois)

- **Criptografia AES:** estude como usar AES (com OpenSSL ou BCrypt) para criptografar strings com uma chave mais forte.
- **Strings de pilha (stack strings):** estude como construir strings **na pilha** (byte a byte) em tempo de execução, sem armazenar o literal no binário.
- **Hash de strings:** estude como usar hashes (ex: DJB2) para comparar strings sem armazenar o texto original.
- **YARA e detecção:** estude como as regras YARA detectam padrões de XOR/rotação e como **strip** (remover símbolos) o binário.

