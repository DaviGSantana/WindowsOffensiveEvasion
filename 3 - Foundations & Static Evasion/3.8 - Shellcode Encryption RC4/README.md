# 📘 3.8 — Cifra de Fluxo RC4 para Criptografia de Shellcode — Nível Iniciante

> **Objetivo:** Entender o que é a cifra de fluxo RC4, como funciona a cifra de fluxo (keystream), como codar o RC4 em C puro (KSA + PRGA), e como criptografar/descriptografar shellcode com RC4. Escrito para quem nunca ouviu falar de RC4 ou de cifra de fluxo.

---

## 🧩 1. O Conceito (com suas palavras)

Nos módulos anteriores, você viu o **XOR** (simples, fraco), o **AES** (forte, mas conhecido e detectável) e o **Speck** (forte, obscuro, sem S-box). Agora, o **RC4** — uma **cifra de fluxo** que fica **no meio do caminho**: mais forte que o XOR repetido, mais simples que o AES, **sem dependência da API do Windows** e **sem S-box** (tabela de consulta).

**O que é uma cifra de fluxo?** Em vez de processar blocos de 16 bytes (como o AES), o RC4 gera um **fluxo de bytes pseudoaleatório** (o **keystream**) e faz **XOR** com o texto plano, byte a byte.

**A diferença crucial:** no XOR simples, a chave é **fixa e repetida** (ex: `0x0C` repetido). No RC4, o keystream é **derivado de um estado de permutação de 256 bytes** que produz uma **sequência pseudoaleatória não repetida**. É como se cada byte do keystream fosse uma chave diferente.

**Por que isso importa?** Porque o RC4 é **mais forte que o XOR** (o keystream não se repete) e **mais simples que o AES** (não precisa de padding, não usa APIs do Windows). Em aplicações ofensivas, o RC4 é uma escolha intermediária: **mais furtivo que o AES** (sem S-box, sem CryptoAPI) e **mais forte que o XOR**.

**Analogia:** O XOR é como usar a **mesma senha** para todas as cartas. O RC4 é como usar uma **sequência de senhas diferentes** (uma para cada byte), gerada a partir de uma chave mestra.

---

## 🧠 2. A Lógica: Como o RC4 Funciona (Passo a Passo)

O RC4 opera em **duas fases** distintas. Ambas devem ser executadas em ordem, com a **mesma chave**, para produzir o keystream.

### 2.1 Fase 1 — KSA (Key Scheduling Algorithm)

O KSA inicializa uma **matriz de estado de 256 bytes** (`S[]`) em uma permutação pseudoaleatória derivada da chave.

**Etapa 1 — Inicialização da identidade:**
```
S[i] = i  for i in 0..255
```
`S[]` começa como uma sequência ascendente simples: `{0, 1, 2, ..., 255}`.

**Etapa 2 — Embaralhamento baseado em chave:**
```
j = 0
for i in 0..255:
    j = (j + S[i] + key[i % keyLen]) % 256
    swap(S[i], S[j])
```
A chave percorre o ciclo `key[i % keyLen]`. Cada byte de `S[]` é trocado com base no material da chave. Após 256 iterações, `S[]` é uma permutação derivada da chave de `{0..255}`.

**Regra crítica:** `S[]` é consumido pelo PRGA. **Nunca** deve ser reutilizado em operações separadas de criptografia/descriptografia. O código cria corretamente uma nova variável local `S[256]` interna ao `RC4()` para cada chamada.

### 2.2 Fase 2 — PRGA (Pseudo-Random Generation Algorithm)

O PRGA percorre o estado de permutação para produzir **um byte de keystream por byte de entrada**.

```
i = 0, j = 0
for k in 0..len-1:
    i = (i + 1) % 256
    j = (j + S[i]) % 256
    swap(S[i], S[j])
    keystream[k] = S[(S[i] + S[j]) % 256]
```
O byte de saída é lido em `S[]` em uma posição derivada de ambos os valores `i` e `j`. O estado evolui a cada byte produzido — sem período, sem repetição para tamanhos de payload práticos.

### 2.3 Propriedade de Simetria

Criptografar e descriptografar com RC4 são a **mesma operação**. Dada a mesma chave:
- KSA produz o mesmo `S[]`.
- PRGA produz o mesmo keystream.
- `ciphertext[i] = plaintext[i] XOR keystream[i]`
- `plaintext[i] = ciphertext[i] XOR keystream[i]`

A função `RC4()` no código é chamada **uma vez para criptografar** e **novamente com o texto cifrado como entrada para descriptografar** — mesma função, mesma chave, mesmo resultado.

---

## 💻 3. O Código: As Funções do RC4 (Linha por Linha)

Aqui estão as funções essenciais do curso, explicadas linha por linha.

### 3.1 `swap` — Troca de Bytes

```cpp
void swap(unsigned char* a, unsigned char* b) {
    unsigned char temp = *a;
    *a = *b;
    *b = temp;
}
```

**O que cada linha faz:**
- `unsigned char temp = *a;` → guarda o valor de `a`.
- `*a = *b;` → coloca o valor de `b` em `a`.
- `*b = temp;` → coloca o valor original de `a` em `b`.

### 3.2 `KSA` — Inicializa e Embaralha o Estado

```cpp
void KSA(unsigned char* s, unsigned char* key, int keyL) {
    for (int i = 0; i < 256; i++) {
        s[i] = i;
    }
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % keyL]) % 256;
        swap(&s[i], &s[j]);
    }
}
```

**O que cada linha faz:**
- `for (int i = 0; i < 256; i++) s[i] = i;` → inicializa `S[]` com `{0, 1, 2, ..., 255}`.
- `int j = 0;` → inicializa `j`.
- `for (int i = 0; i < 256; i++)` → 256 iterações.
- `j = (j + s[i] + key[i % keyL]) % 256;` → calcula o novo `j` usando o byte atual de `S[]` e o byte da chave.
- `swap(&s[i], &s[j]);` → troca os bytes.

### 3.3 `PRGA` — Gera o Keystream

```cpp
unsigned char* PRGA(unsigned char* s, unsigned int len) {
    unsigned char* keystream = (unsigned char*)malloc(len);
    int i = 0, j = 0;
    for (unsigned int k = 0; k < len; k++) {
        i = (i + 1) % 256;
        j = (j + s[i]) % 256;
        swap(&s[i], &s[j]);
        keystream[k] = s[(s[i] + s[j]) % 256];
    }
    return keystream;
}
```

**O que cada linha faz:**
- `unsigned char* keystream = (unsigned char*)malloc(len);` → aloca o buffer do keystream.
- `int i = 0, j = 0;` → inicializa `i` e `j`.
- `for (unsigned int k = 0; k < len; k++)` → para cada byte.
- `i = (i + 1) % 256;` → incrementa `i`.
- `j = (j + s[i]) % 256;` → atualiza `j`.
- `swap(&s[i], &s[j]);` → troca os bytes.
- `keystream[k] = s[(s[i] + s[j]) % 256];` → gera o byte do keystream.
- `return keystream;` → retorna o keystream.

**Atenção:** o `PRGA` modifica `S[]` (é consumido). Por isso, o `RC4()` cria uma nova `S[256]` a cada chamada.

### 3.4 `RC4` — Wrapper (KSA + PRGA + XOR)

```cpp
void RC4(unsigned char* plaintext, unsigned char* ciphertext, unsigned char* key, int keyL, int messageL) {
    unsigned char s[256];
    KSA(s, key, keyL);
    unsigned char* keystream = PRGA(s, messageL);
    for (int i = 0; i < messageL; i++) {
        ciphertext[i] = plaintext[i] ^ keystream[i];
    }
    free(keystream);
}
```

**O que cada linha faz:**
- `unsigned char s[256];` → aloca o estado local (nova a cada chamada).
- `KSA(s, key, keyL);` → inicializa e embaralha o estado.
- `unsigned char* keystream = PRGA(s, messageL);` → gera o keystream.
- `for (int i = 0; i < messageL; i++) ciphertext[i] = plaintext[i] ^ keystream[i];` → aplica XOR com o keystream.
- `free(keystream);` → libera o keystream (evita vazamento de memória).

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código do curso (x64, Visual Studio ou MinGW).
2. **Crie um shellcode de teste** (ex: `0x41, 0x42, 0x43, ...`).
3. **Rode o `RC4()`** para criptografar. Anote o texto cifrado.
4. **Rode o `RC4()` novamente** com o texto cifrado como entrada. O resultado deve ser **igual ao shellcode original**.
5. **Conclusão:** Se o RC4 for simétrico (criptografa e descriptografa com a mesma função e a mesma chave), você **entendeu**.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O texto cifrado não restaura o original:** a chave está errada, ou a `S[]` está sendo reutilizada entre chamadas (o que corrompe o PRGA).
- **A chave é muito curta:** a chave de demonstração `{ 0x13, 0x37, 0xBE, 0xEF }` tem 4 bytes (o mínimo absoluto). Para uso real, use **pelo menos 16 bytes** (ideal: 32 bytes).
- **Os primeiros bytes do keystream são tendenciosos:** o RC4 tem um viés estatístico nos primeiros 256 a 3072 bytes (a vulnerabilidade Fluhrer-Mantin-Shamir, explorada no WEP). Para um implante real, **descarte pelo menos 256 bytes** do keystream antes de usá-lo.
- **O EDR vê:** o RC4 **não tem S-box**, então não há uma assinatura de tabela. Mas o EDR pode detectar o **padrão de instrução** (indexação de arrays, adição modular, troca de bytes). A chave embutida no binário é uma string extraível. O `VirtualAlloc(RWX)` + execução é um padrão comportamental detectável **independentemente** do algoritmo de criptografia.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **RC4 com descarte de keystream:** estude como descartar os primeiros 256 a 3072 bytes do keystream (mitigação do viés).
- **Chave derivada:** estude como derivar a chave de uma fonte externa (ex: um valor de registro, um valor obtido da rede) em vez de embutir no binário.
- **RC4 vs. ChaCha20:** estude o ChaCha20 (cifra de fluxo moderna, usada em TLS) para ver se ela é mais furtiva.
- **Shellcode:** estude como o shellcode é gerado (ex: `msfvenom`) e como ele é executado em memória.

