# 📘 3.11 — Camuflagem IAT (Import Address Table) — Nível Iniciante

> **Objetivo:** Entender o que é a IAT (Import Address Table), por que ela é usada por antivírus para detectar malware, e como "camuflar" a IAT adicionando importações benignas que nunca são executadas. Escrito para quem nunca ouviu falar de IAT, de importações ou de linker.

---

## 🧩 1. O Conceito (com suas palavras)

Quando você compila um programa em C/C++, o **linker** (o programa que junta o seu código com as bibliotecas) precisa saber **quais funções do Windows** o seu programa vai usar. Por exemplo, se você chama `CreateFile`, `VirtualAlloc` ou `MessageBox`, o linker anota isso em uma **tabela** dentro do executável: a **IAT (Import Address Table)**.

A IAT é uma **lista de todas as DLLs e funções** que o executável importa. Por exemplo:
- `kernel32.dll`: `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`.
- `user32.dll`: `MessageBox`, `GetClientRect`.

**Por que isso importa para o malware?**
Porque os antivírus (e ferramentas como CAPA, PEStudio, strings) **leem a IAT** para descobrir o que o executável faz. Se a IAT de um binário contém apenas `VirtualAlloc`, `WriteProcessMemory` e `CreateRemoteThread`, o antivírus **desconfia**: "isso é um injetor de processos".

**A técnica da camuflagem IAT:** o malware adiciona à IAT **importações de funções benignas** (como `DrawTextW`, `SendMessageW`, `CoInitializeEx`) que **nunca são executadas**. O antivírus vê a IAT e pensa: "isso é um aplicativo GUI comum". O binário parece inofensivo.

**Analogia:** Imagine que você quer entrar em uma festa, mas o segurança tem uma lista de "pessoas suspeitas". Você não está na lista, mas também não está na lista de "convidados". Então você **adiciona o seu nome à lista de convidados** (que é pública) e o segurança te deixa entrar. A camuflagem IAT é isso: você "adiciona o seu nome" a uma lista de funções benignas.

---

## 🧠 2. A Lógica: Como a Camuflagem IAT Funciona (Passo a Passo)

### 2.1 O Guarda "Sempre Falso"

O código adiciona uma função (ex: `InitWindowSubsystem`) que contém **chamadas a APIs benignas** (ex: `DrawTextW`, `SendMessageW`), mas elas estão dentro de um **bloco condicional que nunca é executado**:

```c
void InitWindowSubsystem() {
    if (GetCurrentProcessId() == 0) {
        // chamadas a DrawTextW, SendMessageW, LoadIconW, etc.
    }
}
```

**Por que a condição é sempre falsa?**
`GetCurrentProcessId()` retorna o **PID** do processo atual. O **PID 0** é o **Processo Ocioso do Sistema** (um PID interno do kernel que **nunca** é atribuído a nenhum processo de usuário). Então, `GetCurrentProcessId() == 0` é **sempre falso**.

### 2.2 O Linker Não Sabe Que o Bloco É Morto

O linker (a etapa de compilação que gera o `.exe`) **não analisa o fluxo de execução**. Ele apenas vê as **referências a funções** (`DrawTextW`, `SendMessageW`, etc.) e as **resolve**: cada API referenciada recebe uma **entrada na IAT**, independentemente de o bloco ser executado ou não.

**Resultado:** o bloco "morto" **preenche a IAT** exatamente como um bloco ativo faria.

### 2.3 O Otimizador Pode Remover o Bloco

Um **otimizador agressivo** (do compilador) pode perceber que a condição é **sempre falsa** e **eliminar o bloco inteiro** (incluindo as importações). Para evitar isso, usa-se a palavra-chave **`volatile`**:

```c
volatile BOOL b = FALSE;
volatile int n = 0;
```

**O que `volatile` faz:** diz ao compilador que as variáveis **podem mudar a qualquer momento** (efeitos colaterais observáveis). O otimizador não pode eliminar o bloco, porque as atribuições a `b` e `n` são "efeitos colaterais".

### 2.4 A Função Precisa Ser "Chamada"

O linker só mantém uma função no binário se ela **for chamada** em algum lugar. Se `InitWindowSubsystem` nunca for chamada, o linker pode removê-la (junto com as importações). Por isso, a função é chamada **antes de `main()`**:

```c
int main() {
    InitWindowSubsystem();  // chamada "inofensiva" antes do trabalho real
    // ... o código real do malware ...
}
```

**O que isso faz:** o linker vê que `InitWindowSubsystem` é chamada e a mantém no binário. As importações que ela referencia são mantidas na IAT.

---

## 💻 3. O Código: A Camuflagem IAT (Linha por Linha)

Aqui está o código do curso, explicado linha por linha.

```cpp
#include <windows.h>
#include <ole2.h>
#include <string>

// ============================================================
// Função "benigna" que nunca é executada
// ============================================================
void InitWindowSubsystem() {
    // Guarda: GetCurrentProcessId() == 0 é sempre falso
    // O PID 0 é o Processo Ocioso do Sistema, nunca atribuído a processos de usuário.
    volatile BOOL b = FALSE;
    volatile int n = 0;

    if (GetCurrentProcessId() == 0) {
        // Chamadas a APIs benignas (nunca executadas)
        HWND hwnd = GetForegroundWindow();
        RECT rect;
        GetClientRect(hwnd, &rect);
        HDC hdc = GetDC(hwnd);
        DrawTextW(hdc, L"Hello", -1, &rect, DT_LEFT);
        ReleaseDC(hwnd, hdc);

        SetWindowTextW(hwnd, L"Window");
        InvalidateRect(hwnd, NULL, TRUE);
        SendMessageW(hwnd, WM_CLOSE, 0, 0);
        LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1));
        GetSystemMetrics(SM_CXSCREEN);
        EnumWindows(NULL, 0);

        // APIs de COM (ole32)
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CoUninitialize();

        // APIs de kernel32/advapi32
        WCHAR buf[MAX_PATH];
        ExpandEnvironmentStringsW(L"%TEMP%", buf, MAX_PATH);
        WCHAR user[256];
        DWORD size = 256;
        GetUserNameW(user, &size);
    }
}

int main() {
    // Chama a função "benigna" antes do trabalho real
    InitWindowSubsystem();

    // ... o código real do malware (ex: injeção, shellcode) ...
    // Ex: VirtualAlloc, WriteProcessMemory, CreateRemoteThread

    return 0;
}
```

**O que cada linha faz:**

**Parte 1 — A função `InitWindowSubsystem`:**
- `volatile BOOL b = FALSE; volatile int n = 0;` → variáveis `volatile` para impedir o otimizador de eliminar o bloco.
- `if (GetCurrentProcessId() == 0)` → condição **sempre falsa** (PID 0 é o Processo Ocioso).
- `HWND hwnd = GetForegroundWindow();` → obtém a janela em primeiro plano (importa `user32.dll!GetForegroundWindow`).
- `GetClientRect(hwnd, &rect);` → importa `user32.dll!GetClientRect`.
- `DrawTextW(...)` → importa `user32.dll!DrawTextW`.
- `SetWindowTextW(...)` → importa `user32.dll!SetWindowTextW`.
- `SendMessageW(...)` → importa `user32.dll!SendMessageW`.
- `LoadIconW(...)` → importa `user32.dll!LoadIconW`.
- `GetSystemMetrics(...)` → importa `user32.dll!GetSystemMetrics`.
- `EnumWindows(...)` → importa `user32.dll!EnumWindows`.
- `CoInitializeEx(...)` / `CoUninitialize()` → importa `ole32.dll!CoInitializeEx` e `ole32.dll!CoUninitialize`.
- `ExpandEnvironmentStringsW(...)` → importa `kernel32.dll!ExpandEnvironmentStringsW`.
- `GetUserNameW(...)` → importa `advapi32.dll!GetUserNameW`.

**Parte 2 — A `main`:**
- `InitWindowSubsystem();` → chama a função "benigna" antes do trabalho real. O linker mantém a função (e as importações) no binário.
- `// ... o código real do malware ...` → aqui ficam as importações "suspeitas" (ex: `VirtualAlloc`, `WriteProcessMemory`).

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Abra o `.exe` no PE-bear** (ou no `dumpbin /imports`).
3. **Veja a IAT:** ela deve conter **as APIs benignas** (`DrawTextW`, `SendMessageW`, `CoInitializeEx`, `GetUserNameW`) **junto** com as APIs suspeitas (`VirtualAlloc`, `WriteProcessMemory`).
4. **Compare** com um binário que **não** tem a camuflagem: a IAT dele teria **apenas** as APIs suspeitas.
5. **Conclusão:** Se a IAT do binário camuflado contém as APIs benignas, você **entendeu** a camuflagem.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O otimizador removeu o bloco:** use `volatile` nas variáveis locais (`volatile BOOL b = FALSE;`).
- **O linker removeu a função:** chame `InitWindowSubsystem()` no `main()` (antes do trabalho real).
- **A IAT não mudou:** verifique se o compilador está em modo **release** (em debug, o bloco pode ser mantido, mas em release, o otimizador pode remover). Use `volatile`.
- **O EDR vê:** a camuflagem IAT é **apenas uma solução paliativa inicial**. Ela **não** afeta a detecção comportamental (a sequência de chamadas em runtime permanece inalterada). Ela **não** afeta sandboxes dinâmicas. Ela **não** derrota a análise de entropia. Ela **não** ignora a correspondência de assinatura em bytes de código. É mais eficaz contra **mecanismos de assinatura antivírus** que usam hash ou fingerprint na tabela de importação, e contra **ferramentas de triagem inicial** (CAPA, PEStudio, strings + revisão IAT).

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Import Address Table (IAT):** estude a estrutura da IAT no formato PE (o `IMAGE_IMPORT_DESCRIPTOR` e o `IMAGE_THUNK_DATA`).
- **IAT Hooking:** estude como o malware **hooka** a IAT para interceptar chamadas de API (ex: redirecionar `CreateFile` para a sua própria função).
- **Dynamic API Resolution:** estude como o malware resolve APIs **em runtime** (via `GetProcAddress` ou PEB walk) para **não** deixar rastros na IAT.
- **CAPA:** estude como o CAPA analisa a IAT para identificar o comportamento do binário.

