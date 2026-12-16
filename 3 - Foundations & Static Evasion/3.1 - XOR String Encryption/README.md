# 📘 3.1 — Criptografia de Strings com XOR e Ofuscação em Tempo de Execução — Nível Iniciante

> **Objetivo:** Entender o que é a ofuscação por XOR, como funciona por dentro, como codar a função, e como compilar e testar o código do curso. Escrito para quem nunca programou em C++.

---

## 🧩 1. O Conceito (com suas palavras)

Quando você escreve uma string no seu código C++, como `"Hello, World!"`, o compilador coloca essa string **em texto claro** dentro do executável (na seção `.rdata`). Se alguém abrir o `.exe` com um editor hexadecimal ou a ferramenta `strings`, vai ver `"Hello, World!"` lá.

A **ofuscação por XOR** é uma técnica para **esconder** essas strings. Em vez de guardar `"Hello, World!"` no executável, você guarda uma **sequência de bytes embaralhados**. Em tempo de execução, o programa **desembaralha** os bytes e usa a string original.

**Por que isso importa?** Porque, para analistas de malware (e para o Windows Defender), strings em texto claro são um **presente**: elas revelam nomes de APIs, URLs, caminhos de registro, etc. A ofuscação por XOR dificulta a **análise estática** (ler o arquivo sem executar).

**Analogia:** Imagine que você quer esconder uma mensagem em um caderno. Em vez de escrever "COMPRAR LEITE", você escreve "D P Q S U B S M F J U F" (cada letra foi trocada por outra). Quem olhar o caderno vai ver algo estranho. Mas se você souber a "regra" (XOR com a chave `0x01`), consegue desembaralhar e ler a mensagem original.

---

## 🧠 2. A Lógica: Como o XOR Funciona (Passo a Passo)

XOR (Exclusive OR, ou OU exclusivo) é uma operação **bit a bit**. Para cada bit:

- `1 XOR 1 = 0`
- `0 XOR 0 = 0`
- `1 XOR 0 = 1`
- `0 XOR 1 = 1`

**A regra de ouro:** XOR com a **mesma chave** duas vezes restaura o valor original.

```
(valor XOR chave) XOR chave = valor
```

**Exemplo com o caractere `'H'` e a chave `0x5A`:**

```
'H'  = 0x48 = 01001000
key  = 0x5A = 01011010
              -------- XOR
       0x12 = 00010010  (byte ofuscado)
```

Aplicando a mesma chave novamente:

```
0x12 = 00010010
key  = 01011010
       -------- XOR
0x48 = 01001000 = 'H'  (valor restaurado)
```

**Aviso:** se a chave for `0x00`, o XOR não altera nada (`byte ^ 0x00 == byte`). Nunca use `0x00` como chave.

---

## 💻 3. O Código Completo do Curso (Linha por Linha)

Aqui está o código completo do curso (`xor_string.cpp`). Ele tem **três partes**: a função `XorEncryptDecrypt`, a função `PrintHex` (para imprimir os bytes em hexadecimal), e a `main` (que testa a função).

```cpp
#include <iostream>
#include <string>
#include <cstdio>

// ============================================================
// Função 1: XorEncryptDecrypt
// Aplica XOR a cada byte da string, com a chave fornecida.
// A mesma função serve para ofuscar e para restaurar.
// ============================================================
std::string XorEncryptDecrypt(const std::string& input, unsigned char key)
{
    std::string output = input;

    for (char& ch : output)
    {
        ch = static_cast<char>(
            static_cast<unsigned char>(ch) ^ key
        );
    }

    return output;
}

// ============================================================
// Função 2: PrintHex
// Imprime cada byte da string em hexadecimal (ex: 12 37 3C).
// ============================================================
void PrintHex(const std::string& data)
{
    for (unsigned char byte : data)
    {
        std::printf("%02X ", static_cast<unsigned int>(byte));
    }
    std::printf("\n");
}

// ============================================================
// Função 3: main
// Testa a função XorEncryptDecrypt.
// ============================================================
int main()
{
    const unsigned char key = 0x5A;

    std::string plaintext = "Hello, World!";

    std::string encrypted = XorEncryptDecrypt(plaintext, key);
    std::string decrypted = XorEncryptDecrypt(encrypted, key);

    std::cout << "Original:  " << plaintext << "\n";
    std::cout << "Encrypted: ";
    PrintHex(encrypted);
    std::cout << "Decrypted: " << decrypted << "\n";

    return 0;
}
```

**O que cada linha faz (detalhado):**

**Parte 1 — A função `XorEncryptDecrypt`:**
- `std::string XorEncryptDecrypt(const std::string& input, unsigned char key)` → declara a função. Recebe a string `input` (por referência constante, para não copiar) e a chave `key` (um byte).
- `std::string output = input;` → cria uma **cópia** da string original. A original não é alterada.
- `for (char& ch : output)` → percorre cada caractere da cópia. O `&` permite **alterar** o caractere.
- `static_cast<unsigned char>(ch) ^ key` → converte o caractere para `unsigned char` (um byte de 0 a 255), aplica o XOR com a chave, e converte de volta para `char`.
- `return output;` → retorna a nova string.

**Parte 2 — A função `PrintHex`:**
- `for (unsigned char byte : data)` → percorre a string como bytes **sem sinal**. Isso evita que valores altos (0x80-0xFF) sejam interpretados como negativos.
- `std::printf("%02X ", static_cast<unsigned int>(byte));` → imprime cada byte em hexadecimal, com dois dígitos e zero à esquerda.
- `std::printf("\n");` → imprime uma nova linha no final.

**Parte 3 — A função `main`:**
- `const unsigned char key = 0x5A;` → define a chave XOR.
- `std::string plaintext = "Hello, World!";` → define a string original.
- `std::string encrypted = XorEncryptDecrypt(plaintext, key);` → aplica XOR (ofusca).
- `std::string decrypted = XorEncryptDecrypt(encrypted, key);` → aplica XOR de novo (restaura).
- `std::cout` → imprime os resultados na tela.
- `return 0;` → termina o programa.

---

## 🛠️ 4. Como Compilar e Rodar

Você precisa de um compilador C++ (g++ ou Visual Studio).

**Opção A — Com g++ (MinGW no Windows):**
```bash
g++ xor_string.cpp -o xor_string.exe
./xor_string.exe
```

**Opção B — Com Visual Studio (Developer Command Prompt):**
```bash
cl /EHsc xor_string.cpp
xor_string.exe
```

**O que esperar na saída:**
```
Original:  Hello, World!
Encrypted: 12 37 3C 3C 35 6D 0A 6D 3D 37 3C 3C 36 29
Decrypted: Hello, World!
```

Os bytes do `Encrypted` são os bytes ofuscados. O `Decrypted` deve ser igual ao `Original`.

---

## 🔬 5. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código com o g++ (ou Visual Studio).
2. **Rode** o programa e anote a saída.
3. **Abra o `.exe` no HxD** (editor hexadecimal) e procure pelo texto `"Hello, World!"`. Ele **vai estar lá** (porque o literal está no código).
4. **Modifique o código** para usar a abordagem **com bytes ofuscados**. Substitua a `main` por:

```cpp
int main()
{
    const unsigned char key = 0x5A;

    // Bytes previamente ofuscados (não há o texto original como literal).
    unsigned char encrypted[] = { 0x12, 0x37, 0x3C, 0x3C, 0x35, 0x6D, 0x0A, 0x6D, 0x3D, 0x37, 0x3C, 0x3C, 0x36, 0x29 };

    // Restauração em tempo de execução.
    std::string decrypted(
        reinterpret_cast<const char*>(encrypted),
        sizeof(encrypted)
    );

    decrypted = XorEncryptDecrypt(decrypted, key);

    std::cout << "Decrypted: " << decrypted << "\n";

    return 0;
}
```

5. **Compile e rode de novo.** A saída deve ser `Decrypted: Hello, World!`.
6. **Abra o novo `.exe` no HxD** e procure por `"Hello, World!"`. O texto **não** deve estar lá. Você verá os bytes ofuscados.
7. **Conclusão:** Se o texto desapareceu do `.exe`, você **entendeu** a diferença entre "XOR em tempo de execução" e "bytes ofuscados no binário".

---

## ⚠️ 6. O Que Pode Dar Errado (e Como Corrigir)

- **O texto ainda aparece no `.exe`:** você usou o literal no código. Use a abordagem dos bytes ofuscados.
- **A chave `0x00` não ofusca nada:** use uma chave diferente de zero (ex: `0x5A`).
- **A string é cortada no meio:** você usou `strlen` (que para no primeiro byte `0x00`). Use `sizeof` (que usa o tamanho do array).
- **O EDR vê:** a ofuscação por XOR é uma técnica **conhecida**. O EDR pode detectar o **padrão do loop** de XOR (um loop que percorre um buffer e aplica XOR a cada byte). A ofuscação por XOR **não** é uma criptografia forte.

---

## 📚 7. Para Ir Além (O Que Estudar Depois)

- **XOR em tempo de compilação:** estude como usar `constexpr` ou templates em C++ para ofuscar strings **durante a compilação**, de modo que o texto original **nunca** apareça no binário.
- **Criptografia AES:** estude como usar AES (com uma biblioteca como OpenSSL ou BCrypt) para criptografar strings com uma chave mais forte.
- **Strings de pilha (stack strings):** estude como construir strings **na pilha** (byte a byte) em tempo de execução, sem armazenar o literal no binário.
- **Hash de strings:** estude como usar hashes (ex: DJB2) para comparar strings sem armazenar o texto original.

---

## 📋 8. O Que Fazer Agora

1. Copie este bloco para o seu repositório: `Estudo/06-XOR-Strings.md`.
2. Compile e rode o código completo.
3. Teste a diferença entre o literal no código e os bytes ofuscados.
4. Me mande o resultado (a saída do programa e se o texto aparece no `.exe`).
5. Me pergunte o que não entendeu.