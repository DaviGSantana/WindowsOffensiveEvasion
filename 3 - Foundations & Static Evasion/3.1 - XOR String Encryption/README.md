# 📘 3.1 — Criptografia de Strings com XOR e Ofuscação em Tempo de Execução — Nível Iniciante

> **Objetivo:** Entender o que é a ofuscação por XOR, por que ela é usada, como funciona por dentro, como codar a função de XOR, e por que ela **não** é uma criptografia forte. Escrito para quem nunca programou em C++ ou nunca ouviu falar de XOR.

---

## 🧩 1. O Conceito (com suas palavras)

Quando você escreve uma string no seu código C++, como `"Hello, World!"`, o compilador coloca essa string **em texto claro** dentro do executável (geralmente na seção `.rdata`). Se alguém abrir o `.exe` com um editor hexadecimal ou a ferramenta `strings`, vai ver `"Hello, World!"` lá.

A **ofuscação por XOR** é uma técnica para **esconder** essas strings. Em vez de guardar `"Hello, World!"` no executável, você guarda uma **sequência de bytes embaralhados**. Em tempo de execução, o programa **desembaralha** os bytes e usa a string original.

**Por que isso importa para você?**
Porque, para analistas de malware (e para o Windows Defender), strings em texto claro são um **presente**: elas revelam nomes de APIs, URLs, caminhos de registro, etc. A ofuscação por XOR dificulta a **análise estática** (ler o arquivo sem executar).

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

**Por que isso é útil?** Porque a **mesma função** pode ser usada para ofuscar e restaurar. Não precisa de uma função diferente para cada direção.

**Aviso:** se a chave for `0x00`, o XOR não altera nada (`byte ^ 0x00 == byte`). Nunca use `0x00` como chave.

---

## 🧱 3. A Função `XorEncryptDecrypt` (Linha por Linha)

Aqui está uma implementação didática em C++. Ela recebe uma string e uma chave de um byte, e retorna uma **nova string** com os bytes aplicados ao XOR.

```cpp
#include <string>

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
```

**O que cada linha faz:**
- `#include <string>` → inclui a biblioteca `std::string` (a classe de strings do C++).
- `std::string output = input;` → cria uma **cópia** da string original. A original não é alterada.
- `for (char& ch : output)` → percorre cada caractere da cópia. O `&` permite **alterar** o caractere.
- `static_cast<unsigned char>(ch) ^ key` → converte o caractere para `unsigned char` (um byte de 0 a 255), aplica o XOR com a chave, e converte de volta para `char`.
- `return output;` → retorna a nova string.

**Uso (a mesma função serve para as duas direções):**

```cpp
const unsigned char key = 0x5A;

std::string plaintext = "Hello, World!";
std::string encrypted = XorEncryptDecrypt(plaintext, key);
std::string decrypted = XorEncryptDecrypt(encrypted, key);
```

- A primeira chamada aplica XOR ao texto original.
- A segunda chamada aplica XOR novamente e restaura os bytes originais.

---

## 🔍 4. Exibindo os Bytes em Hexadecimal

Para ver o resultado da operação (os bytes embaralhados), use `printf` com `%02X`:

```cpp
#include <cstdio>

for (unsigned char byte : encrypted)
{
    std::printf("%02X ", static_cast<unsigned int>(byte));
}
```

**O que cada parte faz:**
- `unsigned char byte` → percorre a string como bytes **sem sinal**. Isso é importante porque, em C++, `char` pode ser **assinado** (valores negativos). Usar `unsigned char` garante que os bytes sejam tratados de `0` a `255`.
- `%X` → imprime em hexadecimal com letras maiúsculas.
- `2` → largura mínima de dois caracteres.
- `0` → preenche com zero à esquerda (ex: `0A` em vez de `A`).
- `static_cast<unsigned int>(byte)` → converte para `unsigned int` para que o `printf` não tenha problemas com o tipo.

---

## ⚠️ 5. A Limitação Mais Importante: XOR em Tempo de Execução **Não** Esconde o Texto Original

Aqui está a pegadinha: se você escrever no código:

```cpp
std::string plaintext = "Hello, World!";
std::string encrypted = XorEncryptDecrypt(plaintext, 0x5A);
```

O compilador vai **gravar `"Hello, World!"` em texto claro** no executável (na seção `.rdata`), **antes** de a função XOR ser executada. Então, se alguém rodar `strings` no `.exe`, ainda vai ver `"Hello, World!"`.

**Como resolver?** Você precisa **ofuscar os bytes antes de compilar** e embutir os bytes ofuscados no código. Em tempo de execução, o programa restaura os bytes apenas quando precisa usá-los.

**Exemplo:**

```cpp
// Bytes previamente ofuscados (não há o texto original como literal).
unsigned char encryptedApiName[] = {
    0x12, 0x37, 0x3C, 0x3C, 0x35
    // ... bytes restantes
};

// Restauração em tempo de execução.
std::string apiName(
    reinterpret_cast<const char*>(encryptedApiName),
    sizeof(encryptedApiName)
);

apiName = XorEncryptDecrypt(apiName, key);

// Usar apiName aqui.
```

**O que cada linha faz:**
- `unsigned char encryptedApiName[] = { ... }` → um array de bytes ofuscados. **Não há texto claro** aqui.
- `reinterpret_cast<const char*>(encryptedApiName)` → trata o array como string.
- `sizeof(encryptedApiName)` → o tamanho explícito (para não depender de terminador nulo).
- `XorEncryptDecrypt(apiName, key)` → restaura a string original em tempo de execução.

**Atenção:** depois que a string é restaurada, ela existe **em memória**. Um analista com um debugger (ou uma ferramenta de dump de memória) pode vê-la. O objetivo do XOR é apenas **dificultar a análise estática** (ler o arquivo), não esconder da memória.

---

## 🔬 6. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile o código** (x64, Visual Studio ou MinGW).
2. **Rode o programa.** Anote os bytes impressos em hexadecimal.
3. **Abra o `.exe` no HxD** (editor hexadecimal) e procure pelo texto `"Hello, World!"`. Se você usou a abordagem **ingênua** (literal no código), o texto estará lá.
4. **Modifique o código** para usar a abordagem **com bytes ofuscados**. Compile de novo.
5. **Abra o novo `.exe` no HxD** e procure por `"Hello, World!"`. O texto **não** deve estar lá. Você verá os bytes ofuscados.
6. **Conclusão:** Se o texto desapareceu do `.exe`, você **entendeu** a diferença entre "XOR em tempo de execução" e "bytes ofuscados no binário".

---

## ⚠️ 7. O Que Pode Dar Errado (e Como Corrigir)

- **O texto ainda aparece no `.exe`:** você usou o literal no código. Use a abordagem dos bytes ofuscados.
- **A chave `0x00` não ofusca nada:** use uma chave diferente de zero (ex: `0x5A`).
- **A string é cortada no meio:** você usou `strlen` (que para no primeiro byte `0x00`). Use `sizeof` (que usa o tamanho do array).
- **O EDR vê:** a ofuscação por XOR é uma técnica **conhecida**. O EDR pode detectar o **padrão do loop** de XOR (um loop que percorre um buffer e aplica XOR a cada byte). O EDR também pode ver a **chave** no binário. A ofuscação por XOR **não** é uma criptografia forte.

---

## 📚 8. Para Ir Além (O Que Estudar Depois)

- **XOR em tempo de compilação:** estude como usar `constexpr` ou templates em C++ para ofuscar strings **durante a compilação**, de modo que o texto original **nunca** apareça no binário.
- **Criptografia AES:** estude como usar AES (com uma biblioteca como OpenSSL ou BCrypt) para criptografar strings com uma chave mais forte.
- **Strings de pilha (stack strings):** estude como construir strings **na pilha** (byte a byte) em tempo de execução, sem armazenar o literal no binário.
- **Hash de strings:** estude como usar hashes (ex: DJB2) para comparar strings sem armazenar o texto original.

