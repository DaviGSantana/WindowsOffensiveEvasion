# 📘 4.8 — WinAPI Wrapper (Camada de Abstração para Evasão) — Nível Iniciante

> **Objetivo:** Entender o que é um WinAPI Wrapper, por que ele é usado em malware development para esconder chamadas de API, como funciona a resolução dinâmica (sem IAT), e como codar um wrapper simples em C++. Escrito para quem nunca ouviu falar de wrapper, de IAT ou de resolução dinâmica.

---

## 🧩 1. O Conceito (com suas palavras)

Um **WinAPI Wrapper** é uma **camada de abstração** que fica entre o seu código e as APIs do Windows. Em vez de chamar `CreateFile`, `VirtualAlloc` ou `RegOpenKeyEx` **diretamente** no seu código (o que faria esses nomes aparecerem na **IAT** do executável), você chama **funções internas** do seu wrapper (ex: `MyCreateFile`, `MyVirtualAlloc`), que **resolvem** a API real em runtime (via `GetProcAddress` ou PEB walk) e a chamam.

**Por que isso importa?**
Porque a **IAT (Import Address Table)** é uma das primeiras coisas que antivírus e ferramentas de análise estática olham. Se a IAT do seu binário contém apenas `VirtualAlloc`, `WriteProcessMemory` e `CreateRemoteThread`, o antivírus **desconfia**: "isso é um injetor de processos". Com o wrapper, a IAT contém apenas `LoadLibraryA` e `GetProcAddress` (que são genéricos e aparecem em quase todo programa), e as APIs "suspeitas" são resolvidas **em runtime**, sem deixar rastros na IAT.

**Analogia:** A IAT é como a **lista de compras** que você deixa na porta da geladeira. O antivírus lê a lista e sabe o que você vai fazer. O WinAPI Wrapper é como **não deixar lista nenhuma**: você vai à geladeira, olha o que tem, e decide na hora. O antivírus não vê a lista, mas você ainda faz o que precisa.

---

## 🧠 2. A Lógica: Como o WinAPI Wrapper Funciona (Passo a Passo)

### 2.1 O Problema da IAT

Quando você compila um programa que chama `CreateFile`, o linker coloca `CreateFile` na IAT. A IAT é uma **lista de todas as DLLs e funções** que o executável importa. Ferramentas de análise estática (CAPA, PEStudio, `dumpbin /imports`) leem a IAT para descobrir o que o binário faz.

### 2.2 A Solução: Resolução Dinâmica

O WinAPI Wrapper **não importa** as APIs diretamente. Em vez disso, ele:

1. **Carrega a DLL** em runtime (`LoadLibraryA("kernel32.dll")`).
2. **Resolve a função** em runtime (`GetProcAddress(hKernel32, "CreateFileA")`).
3. **Chama a função** via um **ponteiro de função** (um `typedef` que define a assinatura da API).

**Resultado:** a IAT contém apenas `LoadLibraryA` e `GetProcAddress` (genéricos). As APIs "suspeitas" **não aparecem** na IAT.

### 2.3 O que é um Ponteiro de Função?

Um **ponteiro de função** é uma variável que guarda o **endereço** de uma função. Em C++, você define o **tipo** da função (o `typedef`) e depois usa uma variável desse tipo para chamar a função.

**Exemplo:**
```cpp
// Define o tipo da função CreateFileA
typedef HANDLE (WINAPI *pCreateFileA)(
    LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE
);

// Resolve a função em runtime
pCreateFileA MyCreateFileA = (pCreateFileA)GetProcAddress(hKernel32, "CreateFileA");

// Chama a função via o ponteiro
HANDLE hFile = MyCreateFileA("C:\\file.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
```

### 2.4 O Wrapper (A Camada de Abstração)

O wrapper é uma **classe** (ou um namespace) que encapsula a resolução dinâmica. O código do malware chama `Wrapper::CreateFile(...)`, e o wrapper resolve a API (se ainda não resolveu), guarda o ponteiro em cache, e chama a função.

**Vantagens:**
- **IAT limpa:** apenas `LoadLibraryA` e `GetProcAddress`.
- **Cache:** a API é resolvida **uma vez** e reutilizada.
- **Abstração:** o código do malware fica mais limpo (não precisa repetir o `GetProcAddress` toda vez).

---

## 💻 3. O Código: WinAPI Wrapper (Linha por Linha)

Aqui está um exemplo de wrapper em C++, explicado linha por linha.

### 3.1 O Wrapper (Classe `WinAPI`)

```cpp
#include <windows.h>
#include <string>
#include <unordered_map>

class WinAPI {
public:
    // 1. Carrega a DLL e resolve a função
    static FARPROC Resolve(const char* dllName, const char* funcName) {
        // Verifica se a DLL já foi carregada
        HMODULE hDll = GetModuleHandleA(dllName);
        if (!hDll) {
            hDll = LoadLibraryA(dllName);
        }

        // Resolve a função
        FARPROC pFunc = GetProcAddress(hDll, funcName);
        return pFunc;
    }

    // 2. Wrapper para CreateFileA
    static HANDLE CreateFileA(
        LPCSTR lpFileName,
        DWORD dwDesiredAccess,
        DWORD dwShareMode,
        LPSECURITY_ATTRIBUTES lpSecurityAttributes,
        DWORD dwCreationDisposition,
        DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile
    ) {
        typedef HANDLE (WINAPI *pCreateFileA)(
            LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE
        );

        static pCreateFileA fn = (pCreateFileA)Resolve("kernel32.dll", "CreateFileA");
        return fn(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                  dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }

    // 3. Wrapper para VirtualAlloc
    static LPVOID VirtualAlloc(
        LPVOID lpAddress,
        SIZE_T dwSize,
        DWORD flAllocationType,
        DWORD flProtect
    ) {
        typedef LPVOID (WINAPI *pVirtualAlloc)(LPVOID, SIZE_T, DWORD, DWORD);

        static pVirtualAlloc fn = (pVirtualAlloc)Resolve("kernel32.dll", "VirtualAlloc");
        return fn(lpAddress, dwSize, flAllocationType, flProtect);
    }
};
```

**O que cada linha faz:**
- `Resolve(dllName, funcName)` → carrega a DLL (se ainda não estiver carregada) e resolve a função via `GetProcAddress`.
- `CreateFileA(...)` → o wrapper para `CreateFileA`. O `static pCreateFileA fn` guarda o ponteiro da função **uma vez** (cache). Na primeira chamada, resolve; nas próximas, reutiliza.
- `VirtualAlloc(...)` → o wrapper para `VirtualAlloc`, com o mesmo padrão.

### 3.2 O Uso no Código do Malware

```cpp
int main() {
    // 1. Chama o wrapper (a IAT não contém CreateFileA nem VirtualAlloc)
    HANDLE hFile = WinAPI::CreateFileA(
        "C:\\file.txt",
        GENERIC_READ,
        0,
        NULL,
        OPEN_EXISTING,
        0,
        NULL
    );

    // 2. Chama o wrapper para VirtualAlloc
    LPVOID mem = WinAPI::VirtualAlloc(
        NULL,
        4096,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    return 0;
}
```

**O que cada linha faz:**
- `WinAPI::CreateFileA(...)` → chama o wrapper, que resolve a API em runtime.
- `WinAPI::VirtualAlloc(...)` → idem.

**O que a IAT contém:** apenas `LoadLibraryA` e `GetProcAddress` (mais as funções do CRT, como `printf`). As APIs "suspeitas" (`CreateFileA`, `VirtualAlloc`) **não aparecem** na IAT.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Abra o `.exe` no PE-bear** (ou no `dumpbin /imports`).
3. **Veja a IAT:** ela deve conter `LoadLibraryA` e `GetProcAddress`, mas **não** `CreateFileA` nem `VirtualAlloc`.
4. **Rode o programa.** Ele deve abrir o arquivo e alocar a memória normalmente (o wrapper resolveu as APIs em runtime).
5. **Conclusão:** Se a IAT não contém as APIs "suspeitas", mas o programa funciona, você **entendeu** o WinAPI Wrapper.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **`Resolve` retorna `NULL`:** verifique se o nome da DLL e da função estão corretos.
- **O wrapper não compila:** verifique se o `typedef` da função está correto (a assinatura precisa bater com a API real).
- **O EDR vê:** o WinAPI Wrapper **esconde** as APIs da **IAT** (análise estática), mas **não** engana a **análise dinâmica** (hooks em runtime). O EDR ainda pode ver a chamada à API se o stub estiver hookado. A resolução via `GetProcAddress` é um **indicador comportamental**: EDRs que interceptam `GetProcAddress` ou `LdrGetProcedureAddress` podem observar a resolução. Além disso, a **string** `"CreateFileA"` (passada para `GetProcAddress`) pode ser detectada por análise de strings, a menos que você use **API Hashing** (módulo 4.2) para esconder o nome.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **API Hashing:** combine o WinAPI Wrapper com **API Hashing** (módulo 4.2) para esconder também os nomes das APIs (em vez de passar `"CreateFileA"` como string, passe o hash).
- **PEB Walk:** em vez de `LoadLibraryA` + `GetProcAddress`, resolva as APIs percorrendo o **PEB** (módulo 1.2) e o **Export Directory** (módulo 4.2) — sem chamar `LoadLibraryA` nem `GetProcAddress`.
- **IAT Hooking:** estude como **hookar** a IAT de outro processo (técnica relacionada).
- **SysWhispers3:** estude a implementação de produção que gera wrappers automaticamente.