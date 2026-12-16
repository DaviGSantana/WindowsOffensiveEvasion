# 📘 3.6 — Criptografia de Shellcode com AES via Windows CryptoAPI — Nível Iniciante

> **Objetivo:** Entender o que é AES, por que ele é melhor que XOR, como funciona a Windows CryptoAPI (`CryptAcquireContext`, `CryptDeriveKey`, `CryptEncrypt`/`CryptDecrypt`), e como codar um criptografador/descriptografador de shellcode em C++. Escrito para quem nunca ouviu falar de AES ou de CryptoAPI.

---

## 🧩 1. O Conceito (com suas palavras)

No módulo 3.5, você viu o **XOR** para ofuscar shellcode. O XOR é **simples**, mas **fraco**: com uma chave de 1 byte, só existem 256 chaves possíveis. Um analista pode testar todas em segundos. Além disso, o XOR **preserva a estrutura estatística** do texto original (se o shellcode tem muitos bytes `0x00`, o texto cifrado também terá padrões).

O **AES (Advanced Encryption Standard)** é uma **cifra de bloco** — o padrão da indústria para criptografia simétrica. Ele substitui o XOR porque:
- **Chave forte:** AES-128 usa uma chave de **16 bytes** (2^128 possibilidades). Computacionalmente inquebrável.
- **Saída aleatória:** o texto cifrado é **indistinguível de dados aleatórios**. Não há padrões estatísticos para explorar.
- **Modo CBC:** cada bloco é XORado com o bloco anterior (ou com o IV, no primeiro bloco). Isso significa que **dois blocos idênticos** produzem **textos cifrados diferentes**.

**Por que isso importa para você?**
Porque o AES **derruba** as heurísticas de entropia e de correspondência de assinaturas. O texto cifrado tem entropia **próxima de 8** (aleatório) e **não contém** os bytes originais do shellcode. Um antivírus que procura por assinaturas de bytes não encontra nada.

**Analogia:** O XOR é como trocar cada letra por outra (regra fixa, fácil de desfazer). O AES é como passar a mensagem por uma **máquina de lavar** 10 vezes (cada rodada embaralha mais), com uma chave de 128 bits. Sem a chave, é impossível voltar atrás.

---

## 🧠 2. A Lógica: Como o AES Funciona (Passo a Passo)

Você **não precisa** entender a matemática interna do AES para usá-lo. O que importa conceitualmente é:

### 2.1 Cifra de Bloco

O AES não processa bytes um de cada vez (como o XOR). Ele processa **blocos de 16 bytes**. Por isso, os dados precisam ser um **múltiplo de 16 bytes** antes da criptografia. O restante é **preenchimento (padding)**.

### 2.2 Chave

- **AES-128:** chave de 16 bytes.
- **AES-256:** chave de 32 bytes.

Internamente, o AES expande a chave em um conjunto de "chaves de rodada" (key schedule). Você nunca manipula essas chaves diretamente.

### 2.3 Rodadas

O AES-128 executa **10 rodadas** de operações em cada bloco (substituição, deslocamento, mistura, XOR com as chaves de rodada). Cada rodada embaralha mais. Após 10 rodadas, o bloco de 16 bytes parece ruído aleatório.

### 2.4 Modo CBC (Cipher Block Chaining)

Antes de criptografar cada bloco, ele é XORado com o **bloco criptografado anterior**. O primeiro bloco é XORado com um valor especial chamado **IV (Initialization Vector)**. Isso significa que, mesmo que dois blocos de texto simples sejam idênticos, seus blocos cifrados serão **diferentes**.

### 2.5 Por que o AES é melhor que o XOR

| Característica | XOR (1 byte) | AES-128 |
| :--- | :--- | :--- |
| Chaves possíveis | 256 | 2^128 |
| Quebra por força bruta | Segundos | Impossível |
| Saída | Preserva estrutura estatística | Indistinguível de aleatório |
| Padrões | Sim (bytes repetidos) | Não (CBC) |

---

## 🔑 3. Derivação de Chaves (Por Que Não Usar a Chave Diretamente?)

A chave bruta (ex: `SECRETKEY1234567`, 16 bytes) **não** é passada diretamente para o AES. Ela é primeiro transformada em um **hash SHA-256** (via `CryptHashData`), e o resultado do hash é usado para derivar a chave AES real (via `CryptDeriveKey`).

**Por quê?** Porque a derivação de chaves da CryptoAPI garante que o material da chave atenda aos requisitos internos do provedor. Também significa que você pode usar uma **senha legível** como entrada — o hash a converte para o tamanho e formato corretos.

**Implicação prática:** tanto o criptografador quanto o descriptografador devem usar **os mesmos bytes de chave** e o **mesmo algoritmo de hash** na mesma sequência de derivação.

---

## 🧱 4. O IV (Vetor de Inicialização)

O IV é composto por **16 bytes** de dados que inicializam a cadeia CBC. Nesta implementação, o IV é **inteiramente zero** (`BYTE iv[16] = { 0 }`).

**Implicação:** com uma chave fixa e um IV fixo, o mesmo texto simples **sempre** produz o mesmo texto cifrado. Isso é **determinístico** (útil para incorporar o resultado no código-fonte). Mas significa que um analista que já viu o texto cifrado antes pode reconhecê-lo. Em produção, um **IV aleatório** é gerado a cada criptografia e adicionado ao início do texto cifrado.

---

## 💻 5. O Código: As Funções da CryptoAPI (Linha por Linha)

Aqui estão as funções da CryptoAPI usadas no curso, explicadas linha por linha.

### 5.1 `CryptAcquireContext` — Obtém o Provedor

```cpp
HCRYPTPROV hProv = 0;
CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
```

**O que cada linha faz:**
- `HCRYPTPROV hProv = 0;` → declara o handle do provedor (inicialmente zero).
- `CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);` → obtém um handle para um **CSP (Cryptographic Service Provider)**. Os parâmetros:
  - `&hProv`: onde guardar o handle.
  - `NULL`: o nome do provedor (padrão).
  - `NULL`: o tipo do provedor (padrão).
  - `PROV_RSA_AES`: o tipo de provedor que suporta AES.
  - `CRYPT_VERIFYCONTEXT`: não precisamos de um **keystore** (não armazenamos chaves no disco).

### 5.2 `CryptCreateHash` e `CryptHashData` — Cria o Hash da Chave

```cpp
HCRYPTHASH hHash = 0;
CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
CryptHashData(hHash, (BYTE*)key, (DWORD)strlen(key), 0);
```

**O que cada linha faz:**
- `HCRYPTHASH hHash = 0;` → declara o handle do hash.
- `CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);` → cria um objeto hash usando **SHA-256**. O `hProv` é o provedor.
- `CryptHashData(hHash, (BYTE*)key, (DWORD)strlen(key), 0);` → alimenta o hash com os bytes da chave. O hash é finalizado internamente quando `CryptDeriveKey` é lido.

### 5.3 `CryptDeriveKey` — Deriva a Chave AES

```cpp
HCRYPTKEY hKey = 0;
CryptDeriveKey(hProv, CALG_AES_128, hHash, 0, &hKey);
```

**O que cada linha faz:**
- `HCRYPTKEY hKey = 0;` → declara o handle da chave AES.
- `CryptDeriveKey(hProv, CALG_AES_128, hHash, 0, &hKey);` → deriva uma chave simétrica a partir do hash. `CALG_AES_128` especifica AES-128. O `hHash` fornece o material da chave. O `hKey` é o handle opaco da chave AES.

### 5.4 `CryptSetKeyParam` — Configura o IV

```cpp
BYTE iv[16] = { 0 };
CryptSetKeyParam(hKey, KP_IV, iv, 0);
```

**O que cada linha faz:**
- `BYTE iv[16] = { 0 };` → o IV (16 bytes zero).
- `CryptSetKeyParam(hKey, KP_IV, iv, 0);` → configura o **IV** para o modo CBC.

### 5.5 `CryptEncrypt` — Criptografa o Shellcode

```cpp
DWORD dataLen = (DWORD)buffer.size();
DWORD bufLen = (DWORD)buffer.size();

CryptEncrypt(hKey, 0, TRUE, 0, buffer.data(), &dataLen, bufLen);
```

**O que cada linha faz:**
- `DWORD dataLen = (DWORD)buffer.size();` → o tamanho dos dados (entrada).
- `DWORD bufLen = (DWORD)buffer.size();` → a capacidade do buffer.
- `CryptEncrypt(hKey, 0, TRUE, 0, buffer.data(), &dataLen, bufLen);` → criptografa **in-place**. O `TRUE` indica que é o último (e único) bloco — aciona o preenchimento PKCS#7, se necessário. O `dataLen` é atualizado com o tamanho criptografado. O `bufLen` é a capacidade do buffer.

**Atenção:** `CryptEncrypt` pode adicionar **preenchimento PKCS#7**, o que pode aumentar o tamanho da saída em até 16 bytes. Por isso, o buffer precisa ser grande o suficiente. Se o buffer for pequeno, `CryptEncrypt` retorna `ERROR_MORE_DATA`, e o loop dobra o tamanho do buffer e tenta novamente.

### 5.6 `CryptDecrypt` — Descriptografa o Shellcode

```cpp
DWORD dataLen = (DWORD)buffer.size();
CryptDecrypt(hKey, 0, TRUE, 0, buffer.data(), &dataLen);
```

**O que cada linha faz:**
- `CryptDecrypt(hKey, 0, TRUE, 0, buffer.data(), &dataLen);` → descriptografa **in-place**. O `TRUE` remove o preenchimento PKCS#7 automaticamente e retorna o comprimento original.

### 5.7 Limpeza (Ordem Importante)

```cpp
CryptDestroyKey(hKey);
CryptDestroyHash(hHash);
CryptReleaseContext(hProv, 0);
```

**O que cada linha faz:**
- `CryptDestroyKey(hKey);` → destrói a chave AES.
- `CryptDestroyHash(hHash);` → destrói o hash.
- `CryptReleaseContext(hProv, 0);` → libera o provedor.

**Atenção:** a ordem é **inversa** da aquisição. Liberar o contexto antes de destruir a chave ou o hash é comportamento indefinido e pode causar vazamentos de handles ou falhas.

---

## 🧱 6. Gerenciamento de Preenchimento e Buffer

O AES exige que a entrada seja um **múltiplo de 16 bytes**. Duas camadas de preenchimento são aplicadas:

**1. Preenchimento manual (no código):**
```cpp
size_t padding = (16 - (buffer.size() % 16)) % 16;
buffer.resize(buffer.size() + padding, 0);
```
São adicionados bytes zero para atingir o próximo limite de 16 bytes. Se os dados já estiverem alinhados, o preenchimento é 0.

**2. Preenchimento PKCS#7 (feito pelo `CryptEncrypt` com `Final=TRUE`):**
O `CryptEncrypt` pode adicionar seu próprio preenchimento PKCS#7, o que pode aumentar o tamanho da saída em até 16 bytes em relação à entrada. É por isso que existe o loop de repetição (`ERROR_MORE_DATA`) — o buffer precisa ser grande o suficiente para o texto cifrado com preenchimento.

**Para descriptografia:** `CryptDecrypt` com `Final=TRUE` remove o preenchimento PKCS#7 automaticamente e retorna o comprimento original.

---

## 🔬 7. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código do curso (x64, Visual Studio ou MinGW).
2. **Rode** o criptografador com um shellcode de teste (ex: `0x41, 0x42, 0x43, ...`).
3. **Anote** o texto cifrado (a saída em hexadecimal). Ele deve ser **indistinguível de aleatório**.
4. **Rode** o descriptografador com o texto cifrado. O resultado deve ser **igual ao shellcode original**.
5. **Compare** com o XOR: o texto cifrado do AES **não** tem os bytes originais. O texto cifrado do XOR **preserva** a estrutura estatística.
6. **Conclusão:** Se o texto cifrado do AES é aleatório e o descriptografador restaura o original, você **entendeu** o AES.

---

## ⚠️ 8. O Que Pode Dar Errado (e Como Corrigir)

- **`CryptAcquireContext` falha:** verifique se o provedor `PROV_RSA_AES` está disponível (no Windows moderno, sempre está).
- **`CryptEncrypt` retorna `ERROR_MORE_DATA`:** o buffer é pequeno demais para o texto cifrado com preenchimento. Dobre o tamanho do buffer e tente novamente.
- **O texto cifrado ainda tem padrões:** você usou o modo ECB (não CBC) ou um IV fixo. Use CBC com IV aleatório.
- **O EDR vê:** a sequência `CryptAcquireContext` → `CryptDeriveKey` → `CryptDecrypt` seguida de `VirtualAlloc(RWX)` + execução é um **padrão comportamental conhecido**. Os EDRs interceptam essa sequência. A chave embutida no binário (ex: `SECRETKEY1234567`) é uma **string** que pode ser extraída por análise de strings. Em produção, a chave é derivada de algo que não está armazenado no binário (ex: um valor de registro, um valor obtido da rede).

---

## 📚 9. Para Ir Além (O Que Estudar Depois)

- **AES manual:** estude como implementar o AES manualmente (sem a CryptoAPI) para evitar a detecção da sequência de APIs.
- **BCrypt:** estude a API `BCrypt` (a nova geração da CryptoAPI) para ver se ela é mais furtiva.
- **IV aleatório:** estude como gerar um IV aleatório por sessão e anexá-lo ao texto cifrado.
- **Shellcode:** estude como o shellcode é gerado (ex: `msfvenom`) e como ele é executado em memória.

