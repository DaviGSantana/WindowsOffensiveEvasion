# 📘 5.3 — Crystal Palace: Linker de Shellcode PIC em C (COFF/BOF) — Nível Iniciante

> **Objetivo:** Entender o que é o Crystal Palace, o que é um BOF (Beacon Object File), como funciona a convenção `MODULE$Function`, como escrever um payload em C, compilar com o `cs-build`, e testar. Escrito para quem nunca ouviu falar de Crystal Palace, de BOF ou de linker PIC.

---

## 🧩 1. O Conceito (com suas palavras)

O **Crystal Palace** é um **linker de código independente de posição (PICO)** para shellcode do Windows, escrito em **C** por Raphael Mudge (o criador do Cobalt Strike). Ele gera um **`.bin` de shellcode plano** a partir de **código-fonte C**, usando a mesma convenção de resolução de API (`MODULE$Function`) usada pelos **BOFs (Beacon Object Files)** do Cobalt Strike.

**O que é um BOF?** Um **Beacon Object File** é um arquivo objeto **COFF** (o formato de objeto do Windows) que pode ser carregado **em memória** pelo Cobalt Strike (comando `inline-execute`) **sem tocar no disco**. Ele é usado para executar código C/C++ arbitrário dentro do processo do Beacon.

**O que é um linker PIC?** Um **linker** é a ferramenta que junta o código-objeto com as bibliotecas para gerar o executável. Um **linker PIC** (Position Independent Code) gera código que **não depende de um endereço fixo** na memória — pode ser executado em **qualquer lugar**. O Crystal Palace é um linker PIC que gera um `.bin` de shellcode a partir de código C.

**Por que isso importa?**
Porque o Crystal Palace permite que você escreva **código C normal** (com `MessageBoxA`, `CreateProcessA`, etc.) e o transforme em **shellcode PIC** que pode ser injetado em qualquer lugar. O código gerado **não tem strings legíveis** (os nomes das APIs são resolvidos por hash) e **não tem tabela de importação** (a resolução é feita em runtime via PEB walk). Isso o torna **muito mais furtivo** que o Msfvenom ou o Donut.

**Analogia:** O Msfvenom e o Donut são como **comprar um bolo pronto**. O Stardust e o Crystal Palace são como **assar o seu próprio bolo**. O Stardust é em C++20; o Crystal Palace é em C e usa a convenção **BOF** (compatível com o Cobalt Strike).

---

## 🧠 2. A Lógica: Como o Crystal Palace Funciona (Passo a Passo)

### 2.1 A Convenção `MODULE$Function`

O Crystal Palace usa a mesma convenção de nomenclatura de API que os BOFs do Cobalt Strike: **`MODULE$FunctionName`**, onde `MODULE` é o nome da DLL em **maiúsculas**.

**Para usar uma API do Windows, você declara um protótipo local com o nome `MODULE$Function` e, em seguida, a chama normalmente.** O linker Crystal Palace substitui essas referências de símbolos por **código de resolução de hash** e **PEB walk** em tempo de execução.

**Estilo 1 — prefixo `WINUSERAPI`:**
```c
WINUSERAPI int WINAPI USER32$MessageBoxA(
    HWND hWnd,
    LPCSTR lpText,
    LPCSTR lpCaption,
    UINT uType
);
```

**Estilo 2 — `__declspec(dllimport)`:**
```c
__declspec(dllimport) BOOL WINAPI KERNEL32$CreateProcessA(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
    BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION
);
__declspec(dllimport) DWORD WINAPI KERNEL32$WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL  WINAPI KERNEL32$CloseHandle(HANDLE);
```

**Chamando:**
```c
USER32$MessageBoxA(NULL, "Hello", "Caption", MB_OK);
KERNEL32$CreateProcessA("notepad.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
```

### 2.2 O Arquivo `.spec`

O arquivo `.spec` (de "specification") é um arquivo de texto que o Crystal Palace usa para saber **quais funções exportar** e **quais imports declarar**.

```spec
; messagebox.spec
[pico]
  exports  = go
  imports  = USER32$MessageBoxA
```

| Campo | Significado |
| :--- | :--- |
| `[pico]` | Seção de saída PIC. |
| `exports` | Nome da função de **ponto de entrada** (convenção: `go`). |
| `imports` | Pares `MODULE$Function` que o linker resolve em tempo de execução. |

**Atenção:** o `MODULE` deve ser em **maiúsculas**. O linker gera código PEB para cada importação declarada.

### 2.3 O Ponto de Entrada (`go`)

O ponto de entrada do payload é uma função chamada `go` (convenção do Crystal Palace).

```c
void go(void) {
    // A sua lógica aqui
}
```

### 2.4 O Pipeline de Compilação

```
Código C → Objeto COFF → Linker Crystal Palace (resolve stubs MODULE$Function)
         → Link LibTCG → Passagem de mutação (opcional) → flat .bin
```

### 2.5 A `LibTCG`

A **LibTCG** é a biblioteca padrão C **independente de posição**. Ela fornece `memcpy`, `memset`, `strlen`, `strcmp`, `malloc`, `free`, e outras. Ela é **vinculada automaticamente** quando detectada no código-fonte.

### 2.6 Compatibilidade com BOF

O Crystal Palace usa a mesma convenção `MODULE$Function` que os **BOFs do Cobalt Strike**. Um arquivo COFF compilado com o Crystal Palace pode ser carregado pelo **`inline-execute`** do Cobalt Strike **ou** convertido em um `.bin` de shellcode simples para injeção independente. **Mesmo arquivo fonte, uso duplo.**

---

## 💻 3. O Código: Exemplos do Crystal Palace (Linha por Linha)

### 3.1 Exemplo 1 — MessageBox

**`messagebox.spec`:**
```spec
[pico]
  exports  = go
  imports  = USER32$MessageBoxA
```

**`messagebox.c`:**
```c
#include <windows.h>

WINUSERAPI int WINAPI USER32$MessageBoxA(
    HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType);

void go() {
    USER32$MessageBoxA(NULL, "Hello World (COFF)", "Test!", MB_OK);
}
```

**O que cada linha faz:**
- `WINUSERAPI int WINAPI USER32$MessageBoxA(...)` → declara o protótipo da `MessageBoxA` com o prefixo `USER32$`.
- `void go()` → o ponto de entrada.
- `USER32$MessageBoxA(...)` → chama a `MessageBoxA` (o linker resolve o endereço em runtime).

### 3.2 Exemplo 2 — CreateProcess + Wait + Close

**`createprocess.spec`:**
```spec
[pico]
  exports  = go
  imports  = KERNEL32$CreateProcessA
             KERNEL32$WaitForSingleObject
             KERNEL32$CloseHandle
```

**`createprocess.c`:**
```c
#include <windows.h>

__declspec(dllimport) BOOL  WINAPI KERNEL32$CreateProcessA(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
    BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
__declspec(dllimport) DWORD WINAPI KERNEL32$WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL  WINAPI KERNEL32$CloseHandle(HANDLE);

void go(void) {
    STARTUPINFOA        si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };

    KERNEL32$CreateProcessA(
        "C:\\Windows\\System32\\notepad.exe",
        NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi
    );

    KERNEL32$WaitForSingleObject(pi.hProcess, INFINITE);
    KERNEL32$CloseHandle(pi.hProcess);
    KERNEL32$CloseHandle(pi.hThread);
}
```

**O que cada linha faz:**
- Declara as três funções do `kernel32` com o prefixo `KERNEL32$`.
- `STARTUPINFOA si` / `PROCESS_INFORMATION pi` → as estruturas para o `CreateProcessA`.
- `KERNEL32$CreateProcessA(...)` → inicia o `notepad.exe`.
- `KERNEL32$WaitForSingleObject(...)` → aguarda o processo terminar.
- `KERNEL32$CloseHandle(...)` → fecha os handles.

### 3.3 Construção

```bash
cs-build messagebox.spec messagebox.c
# Saída: shellcode.bin
xxd -i shellcode.bin   # -> embutir como array C
```

### 3.4 O Carregador Clássico (Idêntico ao Stardust)

```cpp
void* buf = VirtualAlloc(0, payloadLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
memcpy(buf, shellcode, payloadLen);
DWORD old;
VirtualProtect(buf, payloadLen, PAGE_EXECUTE_READ, &old);
HANDLE th = CreateThread(0, 0, (LPTHREAD_START_ROUTINE)buf, 0, 0, 0);
WaitForSingleObject(th, INFINITE);
```

**O que cada linha faz:**
- `VirtualAlloc` → aloca memória RW.
- `memcpy` → copia o shellcode.
- `VirtualProtect` → muda para RX.
- `CreateThread` → executa o shellcode.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o `messagebox.c` com o `cs-build`:
   ```bash
   cs-build messagebox.spec messagebox.c
   ```
2. **Extraia** os bytes com `xxd -i shellcode.bin`.
3. **Cole** o array no carregador clássico.
4. **Compile e rode** o carregador. A `MessageBox` deve aparecer.
5. **Repita** com o `createprocess.c` (o `notepad.exe` deve abrir).
6. **Conclusão:** Se a `MessageBox` e o `notepad.exe` abriram, você **entendeu** o Crystal Palace.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O `cs-build` não encontra o `.spec`:** verifique se o arquivo `.spec` está no mesmo diretório e se o nome está correto.
- **O linker não resolve o `MODULE$Function`:** verifique se o `MODULE` está em **maiúsculas** (`USER32$`, `KERNEL32$`).
- **O EDR vê:** o perfil é o mesmo do Stardust — o `.bin` **não possui strings**, **tabela de importação** nem **padrões conhecidos**. O **carregador clássico** é a superfície de detecção: `VirtualAlloc` + `VirtualProtect` (RW→RX) + `CreateThread` em um endereço privado anônimo. **Substitua o carregador clássico** por uma técnica de injeção primitiva (ex: APC injection, module stomping) para reduzir a superfície de detecção na fase de carregamento.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **BOFs (Beacon Object Files):** estude como o Cobalt Strike carrega e executa BOFs (o `inline-execute`).
- **Carregadores alternativos:** estude carregadores que não usam `VirtualAlloc` + `CreateThread` (ex: APC injection, module stomping, early bird).
- **LibTCG:** estude as funções da biblioteca padrão PIC do Crystal Palace.
- **Passagem de mutação:** estude como o pipeline de mutação do Crystal Palace ofusca o shellcode gerado.
