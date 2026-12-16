# 📘 3.7 — Criptografia de Shellcode com Speck128/128, CBC e CRC32 — Nível Iniciante

> **Objetivo:** Entender o que é a cifra Speck, por que ela é mais furtiva que AES e XOR, como funciona o modo CBC, como o CRC32 verifica a integridade, e como codar a cifra em C puro (sem APIs do Windows). Escrito para quem nunca ouviu falar de Speck, ARX ou CBC.

---

## 🧩 1. O Conceito (com suas palavras)

No módulo 3.6, você viu o **AES** (via CryptoAPI). O AES é **forte**, mas tem um problema: ele é **muito conhecido**. Os antivírus e EDRs têm **assinaturas** para o AES (a S-box de 256 bytes, as chamadas `CryptAcquireContext`, etc.). Então, se o malware usa AES, o EDR pode detectar.

O **Speck** é uma **cifra de bloco leve** publicada pela **NSA** em 2013. Foi projetada para **ambientes com recursos limitados** (IoT, hardware embarcado). Mas, no contexto ofensivo, o valor dela é outro: **cobertura de assinatura AV/EDR quase nula**. O AES, o XOR e o RC4 estão presentes em malware há décadas — todos os EDRs têm regras para eles. O Speck **não**.

**Por que isso importa?** Porque usar uma cifra **obscura, porém legítima**, troca a **abrangência da detecção** pela **simplicidade de implementação**. O Speck é **autocontido** (cabe em ~50 linhas de C), **não usa APIs do Windows** (sem CryptoAPI), e **não tem S-box** (a tabela de 256 bytes que o AES tem e que é uma assinatura conhecida).

**Analogia:** O AES é como usar uma **fechadura de marca conhecida** (todo mundo sabe como arrombar). O Speck é como usar uma **fechadura artesanal** (poucos sabem como funciona). Ambas são fortes, mas a artesanal é mais difícil de detectar.

---

## 🧠 2. A Lógica: Como o Speck Funciona (Passo a Passo)

O Speck pertence a uma família chamada **cifras ARX** — **A**ddition, **R**otation, **X**OR. Essas são literalmente as **únicas operações** que ele usa. Sem S-box, sem tabelas de consulta, sem key schedule complexo.

### 2.1 Uma Rodada de Criptografia Speck

Um bloco de 128 bits é dividido em **duas metades de 64 bits** (`x` e `y`). Uma rodada é:

```
x = ror(x, 8)      // rotaciona x para a direita em 8 bits
x = x + y          // adição modular
x = x XOR key[i]   // XOR com a chave de rodada
y = rol(y, 3)      // rotaciona y para a esquerda em 3 bits
y = y XOR x        // XOR com o novo x
```

Esse processo é executado **45 vezes** (45 rodadas), com 45 chaves de rodada diferentes. Após 45 rodadas, o bloco de 16 bytes está criptografado.

### 2.2 Por que o ARX é Importante para a Evasão

- **Sem tabelas de consulta:** não há padrões de acesso à memória para identificar.
- **Só instruções aritméticas:** o binário contém apenas `ror`, `add`, `xor` — instruções que aparecem em **inúmeros programas legítimos**.
- **Sem S-box:** o AES tem uma S-box de 256 bytes (uma tabela fixa que aparece literalmente em qualquer implementação). O Speck **não tem**.

### 2.3 O Key Schedule (Cronograma de Chaves)

A chave mestra de 128 bits é dividida em duas metades de 64 bits: `key[0]` e `key[1]`. A derivação das chaves de rodada é:

```
roundKeys[0] = key[0]
b = key[1]
for i in 0..43:
    b = (ror(b, 8) + roundKeys[i]) XOR i
    roundKeys[i+1] = rol(roundKeys[i], 3) XOR b
```

Isso gera **45 chaves de rodada**, armazenadas em `roundKeys[]`. Tanto o criptografador quanto o implante devem executar esse processo com a **mesma chave mestra** antes de qualquer criptografia/descriptografia.

### 2.4 Modo CBC com IV Aleatório

A cifra é executada no modo **CBC (Cipher Block Chaining)**: antes de criptografar cada bloco, ele é XORado com o **bloco criptografado anterior**. O primeiro bloco é XORado com um **IV (Initialization Vector)**.

**Loop de criptografia:**
```
prev = IV
for each 16-byte block:
    block XOR= prev
    speckEncrypt(block)
    prev = block
```

**Loop de descriptografia:**
```
prev = IV
for each 16-byte block:
    temp = block (salva o cifrado)
    speckDecrypt(block)
    block XOR= prev
    prev = temp
```

**Posicionamento do IV no buffer de saída:**
```
[ IV (bytes 0-15) | ciphertext block 0 | ciphertext block 1 | ... ]
```

O IV é gerado com **duas chamadas `rand64()`** semeadas com `time(NULL)`. Como o IV é **aleatório a cada execução**, o mesmo shellcode + a mesma chave produz um **texto cifrado completamente diferente** a cada execução. Isso **invalida** qualquer assinatura construída com base em bytes de payload criptografado.

---

## 💻 3. O Código: As Funções do Speck (Linha por Linha)

Aqui estão as funções essenciais do curso, explicadas linha por linha.

### 3.1 `rol` e `ror` — Rotação de Bits

```cpp
static inline uint64_t rol(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t ror(uint64_t x, int r) {
    return (x >> r) | (x << (64 - r));
}
```

**O que cada linha faz:**
- `rol(x, r)` → rotaciona `x` para a **esquerda** em `r` bits. O `(x << r)` desloca os bits para a esquerda; o `(x >> (64 - r))` traz os bits que saíram de volta para a direita. O `|` combina os dois.
- `ror(x, r)` → rotaciona `x` para a **direita** em `r` bits. O `(x >> r)` desloca para a direita; o `(x << (64 - r))` traz os bits que saíram de volta para a esquerda.

**Atenção:** a rotação é definida para `r` em `[1, 63]`. Se `r == 0` ou `r == 64`, o comportamento é indefinido.

### 3.2 `speckKeySchedule` — Deriva as Chaves de Rodada

```cpp
void speckKeySchedule(const uint64_t key[2], uint64_t roundKeys[45]) {
    roundKeys[0] = key[0];
    uint64_t b = key[1];
    for (int i = 0; i < 44; i++) {
        b = (ror(b, 8) + roundKeys[i]) ^ i;
        roundKeys[i + 1] = rol(roundKeys[i], 3) ^ b;
    }
}
```

**O que cada linha faz:**
- `roundKeys[0] = key[0];` → a primeira chave de rodada é a primeira metade da chave mestra.
- `uint64_t b = key[1];` → `b` é a segunda metade da chave mestra.
- `for (int i = 0; i < 44; i++)` → 44 iterações (gerando 45 chaves de rodada).
- `b = (ror(b, 8) + roundKeys[i]) ^ i;` → atualiza `b` com rotação, adição e XOR.
- `roundKeys[i + 1] = rol(roundKeys[i], 3) ^ b;` → gera a próxima chave de rodada.

### 3.3 `speckEncrypt` — Criptografa um Bloco

```cpp
void speckEncrypt(uint64_t block[2], const uint64_t roundKeys[45]) {
    uint64_t x = block[0];
    uint64_t y = block[1];
    for (int i = 0; i < 45; i++) {
        x = (ror(x, 8) + y) ^ roundKeys[i];
        y = rol(y, 3) ^ x;
    }
    block[0] = x;
    block[1] = y;
}
```

**O que cada linha faz:**
- `uint64_t x = block[0];` → a primeira metade do bloco.
- `uint64_t y = block[1];` → a segunda metade.
- `for (int i = 0; i < 45; i++)` → 45 rodadas.
- `x = (ror(x, 8) + y) ^ roundKeys[i];` → a rodada do Speck (rotação, adição, XOR).
- `y = rol(y, 3) ^ x;` → a segunda parte da rodada.
- `block[0] = x; block[1] = y;` → guarda o resultado no bloco.

### 3.4 `crc32` — Verificação de Integridade

```cpp
uint32_t crc32(const uint8_t* data, size_t len, uint32_t crc) {
    crc = ~crc;
    for (size_t i = 0; i < len; i++) {
        crc = (crc >> 8) ^ crc32_table[(crc ^ data[i]) & 0xFF];
    }
    return ~crc;
}
```

**O que cada linha faz:**
- `crc = ~crc;` → inverte os bits do CRC inicial.
- `for (size_t i = 0; i < len; i++)` → percorre cada byte.
- `crc = (crc >> 8) ^ crc32_table[(crc ^ data[i]) & 0xFF];` → aplica o CRC32 (polinômio `0xEDB88320`).
- `return ~crc;` → inverte os bits do resultado.

**Por que isso importa:** o CRC32 é calculado no **texto original** antes da criptografia, e comparado com a **saída descriptografada**. Se os valores não batem, significa que:
- A chave está incorreta.
- Houve corrupção de memória.
- O payload foi adulterado.

### 3.5 `rand64` — Gera o IV Aleatório

```cpp
uint64_t rand64(void) {
    return ((uint64_t)rand() << 32) | rand();
}
```

**O que cada linha faz:**
- `rand()` → retorna um número pseudo-aleatório.
- `((uint64_t)rand() << 32) | rand()` → combina dois `rand()` em um `uint64_t`.
- O `rand()` é semeado com `time(NULL)` no início do programa.

**Atenção:** o `rand()` do MSVC retorna no máximo 15 bits. Isso é suficiente para um IV aleatório (não precisa ser criptograficamente seguro, apenas diferente a cada execução).

### 3.6 `parseHexKey` — Converte uma String Hex em Chave

```cpp
void parseHexKey(const char* hex, uint64_t key[2]) {
    key[0] = strtoull(hex, NULL, 16);
    key[1] = strtoull(hex + 16, NULL, 16);
}
```

**O que cada linha faz:**
- `key[0] = strtoull(hex, NULL, 16);` → converte os primeiros 16 caracteres hex em `uint64_t`.
- `key[1] = strtoull(hex + 16, NULL, 16);` → converte os próximos 16 caracteres hex em `uint64_t`.

**Limitação crítica:** o `strtoull` analisa **apenas dígitos hexadecimais válidos** (`0-9`, `a-f`, `A-F`). Se a string de chave contiver caracteres inválidos (como `x`, `L`, `z`, `W`), o `strtoull` para no primeiro caractere inválido, e a chave analisada **não corresponde** à string original. Use uma string de chave composta **exclusivamente** por dígitos hexadecimais (ex: `"19181110090801001110980801000908"`).

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código do curso (x64, Visual Studio ou MinGW).
2. **Rode** o criptografador com um shellcode de teste. Anote o **texto cifrado** (o primeiro bloco é o IV).
3. **Rode** o descriptografador com o texto cifrado. O resultado deve ser **igual ao shellcode original**.
4. **Rode o criptografador duas vezes** com o **mesmo shellcode** e a **mesma chave**. Os textos cifrados devem ser **diferentes** (porque o IV é aleatório a cada execução).
5. **Conclusão:** Se o descriptografador restaura o original e os textos cifrados são diferentes a cada execução, você **entendeu** o Speck CBC com IV aleatório.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **A chave está incorreta:** use uma string de **exatamente 32 caracteres hexadecimais** (16 bytes). Se a chave tiver caracteres inválidos, o `strtoull` para e a chave fica errada.
- **O CRC32 falha:** a chave está errada ou houve corrupção de memória. Verifique se o `roundKeys` foi gerado corretamente.
- **O texto cifrado é igual a cada execução:** o IV não está sendo gerado corretamente. Verifique se o `time(NULL)` está sendo usado como semente do `rand()`.
- **O EDR vê:** o Speck **não tem S-box**, então não há uma assinatura de tabela. Mas o EDR pode detectar o **padrão de instrução ARX** (sequência de `ror`, `add`, `xor`). Além disso, o **`VirtualAlloc(RWX)` + execução** é um padrão comportamental detectável **independentemente** do algoritmo de criptografia. A chave embutida no binário é uma string extraível.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Speck128/256:** estude a variante com chave de 256 bits (mais forte).
- **Modo CBC vs. CTR:** estude o modo CTR (Counter), que é mais paralelizável e não precisa de padding.
- **CRC32 vs. HMAC:** estude o HMAC-SHA256 para detecção de adulteração **criptográfica** (o CRC32 não protege contra adulteração deliberada).
- **Shellcode:** estude como o shellcode é gerado (ex: `msfvenom`) e como ele é executado em memória.

