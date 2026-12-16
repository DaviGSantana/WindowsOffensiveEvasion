# 📘 3.5 — XOR Shellcode Encryption — Nível Iniciante

> **Objetivo:** Entender o que é a criptografia XOR de shellcode, como funciona a operação XOR, como codar a função `XOR`, como alocar memória executável e executar o shellcode descriptografado em runtime. Escrito para quem nunca programou em C++ ou nunca ouviu falar de shellcode.

---

## 🧩 1. O Conceito (com suas palavras)

Um **shellcode** é um conjunto de bytes que representam **código executável** (geralmente, uma sequência de instruções de máquina). Ele é usado em exploits e em malware para executar código arbitrário na memória.

O problema: se o shellcode estiver **em texto claro** no arquivo `.exe`, o Windows Defender (e outros antivírus) podem detectá-lo por **assinatura estática** (uma sequência de bytes conhecida). Então, o malware **ofusca** o shellcode com **XOR**.

**O que é XOR?** É uma operação bit a bit que, aplicada com uma **chave**, transforma os bytes do shellcode em bytes "embaralhados". Quando o programa precisa executar o shellcode, ele **desfaz** o XOR (aplicando a mesma chave de novo) e obtém os bytes originais.

**Por que isso importa?** Porque a ofuscação XOR **dificulta a análise estática**: o antivírus não vê o shellcode em texto claro no arquivo. Mas, em runtime, o shellcode é **descriptografado** na memória e executado.

**Analogia:** Imagine que você quer esconder uma mensagem em um caderno. Em vez de escrever "COMPRAR LEITE", você escreve "D P Q S U B S M F J U F" (cada letra foi trocada por outra, via XOR). Quem olhar o caderno vê algo estranho. Mas se você souber a "regra" (XOR com a chave), consegue desembaralhar e ler a mensagem.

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

**Exemplo com o caractere `'A'` (`0x41`) e a chave `0x0C`:**

```
'A'  = 0x41 = 01000001
key  = 0x0C = 00001100
              -------- XOR
       0x4D = 01001101  (byte ofuscado)
```

Aplicando a mesma chave novamente:

```
0x4D = 01001101
key  = 00001100
       -------- XOR
0x41 = 01000001 = 'A'  (valor restaurado)
```

**Por que isso é útil?** Porque a **mesma função** pode ser usada para ofuscar e restaurar. Não precisa de uma função diferente para cada direção.

**Aviso:** se a chave for `0x00`, o XOR não altera nada (`byte ^ 0x00 == byte`). Nunca use `0x00` como chave.

---

## 💻 3. O Código: A Função `XOR` (Linha por Linha)

Aqui está a função `XOR` em C++. Ela recebe um **ponteiro** para os bytes, o **tamanho** (quantidade de bytes) e a **chave**.

```cpp
#include <cstddef>

void XOR(unsigned char* data, size_t size, unsigned char key)
{
    for (size_t i = 0; i < size; i++)
    {
        data[i] ^= key;
    }
}
```

**O que cada linha faz:**
- `#include <cstddef>` → inclui a definição de `size_t` (um tipo de inteiro sem sinal).
- `void XOR(unsigned char* data, size_t size, unsigned char key)` → declara a função. Recebe:
  - `data`: um ponteiro para os bytes (o shellcode).
  - `size`: a quantidade de bytes.
  - `key`: a chave XOR (um byte).
- `for (size_t i = 0; i < size; i++)` → percorre cada byte.
- `data[i] ^= key;` → aplica XOR e armazena o resultado no próprio byte (in-place).

**O que significa `data[i] ^= key`?**
É o mesmo que `data[i] = data[i] ^ key;`. O operador `^=` é o **XOR composto**: aplica XOR e armazena o resultado no próprio elemento.

---

## 🔍 4. Exibindo os Bytes em Hexadecimal (Linha por Linha)

Para ver o resultado da operação, use `std::hex`, `std::setw`, e `std::setfill`:

```cpp
#include <iostream>
#include <iomanip>

for (size_t i = 0; i < size; i++)
{
    std::cout << std::hex << std::setw(2) << std::setfill('0')
              << static_cast<int>(data[i]) << " ";
}
std::cout << std::dec << "\n";
```

**O que cada parte faz:**
- `std::hex` → exibe os valores em hexadecimal.
- `std::setw(2)` → define a largura mínima de 2 caracteres.
- `std::setfill('0')` → preenche com zero à esquerda (ex: `0C` em vez de `C`).
- `static_cast<int>(data[i])` → converte o byte para `int` (para que o `std::cout` não imprima como caractere).
- `std::dec` → volta para decimal (para não afetar o resto do programa).

---

## 🧱 5. `sizeof(shellcode) - 1` (O Que Significa?)

Considere:

```cpp
unsigned char shellcode[] = "ABC";
```

O array contém:

```
0x41 0x42 0x43 0x00
```

O último byte `0x00` é o **terminador nulo** da string.

- `sizeof(shellcode)` → retorna `4` (inclui o terminador).
- `sizeof(shellcode) - 1` → retorna `3` (exclui o terminador).

**Atenção:** isso vale para arrays inicializados como **strings**. Para arrays binários (com tamanho explícito), **não** se deve subtrair 1.

---

## 🛠️ 6. O Conceito de Memória do Windows (VirtualAlloc, VirtualProtect)

Para executar o shellcode, você precisa de **memória executável**. O Windows oferece APIs para isso:

| API | Conceito |
| :--- | :--- |
| `VirtualAlloc()` | Reserva e/ou confirma páginas de memória virtual. |
| `VirtualProtect()` | Modifica as permissões de uma região de memória. |
| `VirtualFree()` | Libera a memória virtual. |
| `CreateThread()` | Cria uma thread. |
| `WaitForSingleObject()` | Aguarda um objeto atingir um estado. |
| `memcpy()` | Copia dados entre regiões de memória. |

**Permissões de memória:**

| Permissão | Significado |
| :--- | :--- |
| `PAGE_READWRITE` | Leitura e escrita. |
| `PAGE_EXECUTE_READ` | Leitura e execução. |
| `PAGE_EXECUTE_READWRITE` | Leitura, escrita e execução. |

**O fluxo típico (RW → RX):**
1. `VirtualAlloc` com `PAGE_READWRITE` (para escrever o shellcode).
2. `memcpy` para copiar o shellcode descriptografado.
3. `VirtualProtect` para mudar para `PAGE_EXECUTE_READ` (para executar).
4. `CreateThread` para executar o shellcode.

**Por que isso importa?** Porque o EDR pode detectar a chamada `VirtualAlloc` com `PAGE_EXECUTE_READWRITE` (que é suspeita). A técnica RW → RX é mais furtiva: você aloca como `RW`, escreve o shellcode, e **depois** muda para `RX`.

---

## 🔬 7. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Crie um shellcode de teste** (pode ser qualquer sequência de bytes, ex: `0x41, 0x42, 0x43`).
3. **Aplique o XOR** e imprima os bytes ofuscados.
4. **Aplique o XOR de novo** e imprima os bytes restaurados. Eles devem ser iguais aos originais.
5. **Conclusão:** Se os bytes restaurados são iguais aos originais, você **entendeu** a reversibilidade do XOR.

---

## ⚠️ 8. O Que Pode Dar Errado (e Como Corrigir)

- **O texto ainda aparece no `.exe`:** você usou o literal no código. Use a abordagem de bytes ofuscados (ou compile-time).
- **A chave `0x00` não ofusca nada:** use uma chave diferente de zero (ex: `0x0C`).
- **O shellcode não executa:** verifique se a memória está com permissão `PAGE_EXECUTE_READ`. Use `VirtualProtect` se necessário.
- **O EDR vê:** a ofuscação XOR é uma técnica **conhecida**. O EDR pode detectar o **padrão do loop** de XOR e a **chave** no binário. A ofuscação XOR **não** é uma criptografia forte.

---

## 📚 9. Para Ir Além (O Que Estudar Depois)

- **XOR em tempo de compilação:** estude o módulo 3.2 (ofuscar em tempo de compilação, não em runtime).
- **Criptografia AES:** estude como usar AES (com OpenSSL ou BCrypt) para criptografar o shellcode com uma chave mais forte.
- **Strings de pilha (stack strings):** estude como construir strings **na pilha** (byte a byte) em tempo de execução, sem armazenar o literal no binário.
- **Shellcode:** estude como o shellcode é gerado (ex: `msfvenom`) e como ele é executado em memória.
