# 📘 4.1 — WinAPI vs API Nativa (Nt/Zw) — Nível Iniciante

> **Objetivo:** Entender a diferença entre as APIs Win32 (kernel32/advapi32) e as APIs nativas (ntdll), como o EDR coloca hooks na ntdll, e como chamar APIs nativas diretamente (via `GetProcAddress`) para reduzir a superfície de detecção. Escrito para quem nunca programou com APIs do Windows ou nunca ouviu falar de ntdll.

---

## 🧩 1. O Conceito (com suas palavras)

O Windows tem **várias camadas de APIs**. Quando você escreve `OpenProcess` no seu código, você está chamando uma **API Win32** (que fica em `kernel32.dll`). Essa API é um **wrapper** (um "envelope") que, por dentro, chama uma **API nativa** (que fica em `ntdll.dll`). A API nativa, por sua vez, faz uma **system call** (a transição para o kernel) e o kernel executa a operação de verdade.

**O que é o EDR?** O EDR (Endpoint Detection and Response) é um software de segurança que **monitora** as chamadas de API. Para isso, ele **coloca hooks** (ganchos) nos **stubs** das APIs nativas da `ntdll.dll`. Um hook é uma modificação nos primeiros bytes da função (ex: um `JMP` para o código do EDR). Quando o seu programa chama `OpenProcess`, o EDR **vê** a chamada e pode bloquear.

**A técnica:** em vez de chamar `OpenProcess` (que passa pela `kernel32.dll` → `ntdll.dll` hookada), você chama a **API nativa diretamente** (`NtOpenProcess`), via `GetProcAddress`, **sem** importá-la estaticamente. Isso **reduz** a superfície de detecção (o EDR ainda pode ver a chamada se o stub estiver hookado, mas você não deixa rastros na IAT).

**Analogia:** O `OpenProcess` é como pedir uma pizza pelo aplicativo (o EDR vê o pedido). A `NtOpenProcess` é como ir direto à cozinha e pedir (o EDR ainda pode ver, mas você não usou o aplicativo). A **system call direta** é como pular o muro da cozinha (o EDR não vê).

---

## 🧠 2. A Lógica: As Camadas de Chamada do Windows (Passo a Passo)

A pilha de chamadas do Windows é assim:

```
Seu código
    ↓
kernel32.dll / kernelbase.dll    ← API Win32 (OpenProcess mora aqui)
    ↓
ntdll.dll (stubs Nt*)            ← EDR coloca hooks AQUI (JMP trampolines)
    ↓
instrução syscall                ← transição para o kernel
    ↓
ntoskrnl.exe                     ← implementação real (NtOpenProcess do kernel)
```

**Caminho Win32:** seu código → `kernel32` → `ntdll` (**HOOKED**) → `syscall` → kernel.
**Caminho da API nativa:** seu código → stub `ntdll` (pode estar hookado) → `syscall` → kernel.
**Caminho direto (syscall):** seu código → `syscall` (sem usar `ntdll`) — abordado em lições posteriores.

**O que o EDR faz:** ele modifica os primeiros bytes dos stubs da `ntdll.dll` (ex: `NtOpenProcess`) com um `JMP` para o código dele. Quando o seu programa chama `OpenProcess` (ou `NtOpenProcess`), o EDR **vê** a chamada.

**O que a técnica faz:** você chama `NtOpenProcess` **diretamente** (via `GetProcAddress`), **sem** importá-la estaticamente na IAT. O EDR ainda pode ver a chamada (se o stub estiver hookado), mas você **reduz** a superfície de detecção (não deixa rastros na IAT).

---

## 🔍 3. `OpenProcess` vs. `NtOpenProcess` (Tabela de Comparação)

| Propriedade | `OpenProcess` (Win32) | `NtOpenProcess` (Nativo) |
| :--- | :--- | :--- |
| **Módulo** | `kernel32.dll` / `kernelbase.dll` | `ntdll.dll` |
| **Tabela de importação** | Dependência estática visível para os scanners | **Não importado** — resolvido via `GetProcAddress` |
| **Ponto de gancho EDR** | Patch JMP no stub `NtOpenProcess` da `ntdll` | Mesmo stub (gancho ignorado somente se `ntdll` desengatado) |
| **Estilo do parâmetro** | `DWORD`, `BOOL`, `DWORD` | `OBJECT_ATTRIBUTES`, `CLIENT_ID`, `ACCESS_MASK` |
| **Valor de retorno** | `HANDLE` ou `NULL` + `GetLastError()` | `NTSTATUS` (código) + handle de saída |
| **Informações de erro** | `GetLastError()` retorna o código Win32 | `NTSTATUS` diretamente (ex: `0xC0000005`) |
| **Camadas percorridas** | `kernel32` → `ntdll` → `syscall` | `ntdll` stub → `syscall` |

---

## 🧱 4. As Estruturas da API Nativa

### 4.1 `OBJECT_ATTRIBUTES`

Descreve um objeto NT para operações de abertura/criação. Inicializado com a macro `InitializeObjectAttributes`.

| Campo | Tipo | Descrição |
| :--- | :--- | :--- |
| `Length` | `ULONG` | Deve ser `sizeof(OBJECT_ATTRIBUTES)` |
| `RootDirectory` | `HANDLE` | Handle do diretório pai, ou `NULL` |
| `ObjectName` | `PUNICODE_STRING` | Nome do objeto, ou `NULL` ao usar `CLIENT_ID` |
| `Attributes` | `ULONG` | Flags: `OBJ_CASE_INSENSITIVE`, `OBJ_INHERIT`, etc. |
| `SecurityDescriptor` | `PVOID` | Descritor de segurança opcional |
| `SecurityQualityOfService` | `PVOID` | QoS opcional |

**Ao abrir um processo pelo PID (não pelo nome), `ObjectName = NULL` e `RootDirectory = NULL`.**

### 4.2 `CLIENT_ID`

Identifica um processo e, opcionalmente, uma thread por seus IDs de kernel.

| Campo | Tipo | Descrição |
| :--- | :--- | :--- |
| `UniqueProcess` | `HANDLE` | ID do processo convertido para `HANDLE`: `(HANDLE)(ULONG_PTR)pid` |
| `UniqueThread` | `HANDLE` | ID da thread, ou `NULL` ao abrir um processo |

### 4.3 `ACCESS_MASK`

Uma `DWORD` máscara de bits que especifica os direitos de acesso. As mesmas constantes se aplicam tanto às APIs Win32 quanto às nativas (`PROCESS_ALL_ACCESS`, `PROCESS_QUERY_INFORMATION`, etc.).

### 4.4 `NTSTATUS`

Código de status de 32 bits retornado por todas as APIs nativas.

| Valor | Significado |
| :--- | :--- |
| `0x00000000` | `STATUS_SUCCESS` |
| `0xC0000005` | `STATUS_ACCESS_VIOLATION` |
| `0xC0000022` | `STATUS_ACCESS_DENIED` |
| `0xC000000D` | `STATUS_INVALID_PARAMETER` |

Use `NT_SUCCESS(status)` para verificar o sucesso: verdadeiro quando `status >= 0`.

---

## 💻 5. O Código: `NtOpenProcess` (Linha por Linha)

Aqui está a assinatura da `NtOpenProcess` e um exemplo de uso.

### 5.1 A Assinatura

```cpp
typedef NTSTATUS (NTAPI *pNtOpenProcess)(
    PHANDLE            ProcessHandle,    // [out] recebe o handle aberto
    ACCESS_MASK        DesiredAccess,    // [in]  direitos de acesso solicitados
    POBJECT_ATTRIBUTES ObjectAttributes, // [in]  descritor de objeto NT
    PCLIENT_ID         ClientId          // [in]  {pid, tid} para identificar o alvo
);
```

**Atenção:** `NtOpenProcess` **não** é declarada nos cabeçalhos padrão do SDK. Deve ser definida por `typedef` e resolvida via `GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenProcess")`.

### 5.2 O Exemplo de Uso

```cpp
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pNtOpenProcess)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID
);

int main() {
    // 1. Resolve a função NtOpenProcess em ntdll.dll
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    pNtOpenProcess NtOpenProcess = (pNtOpenProcess)GetProcAddress(hNtdll, "NtOpenProcess");

    // 2. Prepara o CLIENT_ID com o PID do alvo (ex: 1234)
    CLIENT_ID clientId = { 0 };
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)1234;
    clientId.UniqueThread = NULL;

    // 3. Prepara o OBJECT_ATTRIBUTES
    OBJECT_ATTRIBUTES objAttr = { 0 };
    InitializeObjectAttributes(&objAttr, NULL, 0, NULL, NULL);

    // 4. Chama NtOpenProcess
    HANDLE hProcess = NULL;
    NTSTATUS status = NtOpenProcess(
        &hProcess,
        PROCESS_ALL_ACCESS,
        &objAttr,
        &clientId
    );

    // 5. Verifica o resultado
    if (NT_SUCCESS(status)) {
        // Handle aberto com sucesso
    }

    return 0;
}
```

**O que cada linha faz:**
- `HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");` → obtém o handle da `ntdll.dll` (já carregada no processo).
- `pNtOpenProcess NtOpenProcess = (pNtOpenProcess)GetProcAddress(hNtdll, "NtOpenProcess");` → resolve o endereço da `NtOpenProcess` em runtime.
- `CLIENT_ID clientId = { 0 };` → inicializa o `CLIENT_ID`.
- `clientId.UniqueProcess = (HANDLE)(ULONG_PTR)1234;` → define o PID do alvo.
- `OBJECT_ATTRIBUTES objAttr = { 0 };` → inicializa o `OBJECT_ATTRIBUTES`.
- `InitializeObjectAttributes(&objAttr, NULL, 0, NULL, NULL);` → inicializa com `ObjectName = NULL` (porque estamos usando `CLIENT_ID`).
- `NTSTATUS status = NtOpenProcess(...);` → chama a API nativa.
- `if (NT_SUCCESS(status))` → verifica se o status é `STATUS_SUCCESS` (ou outro código de sucesso).

---

## 🔬 6. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa com um PID válido (ex: o PID do `notepad.exe`).
3. **Anote** o `status` retornado. Ele deve ser `STATUS_SUCCESS` (`0x00000000`).
4. **Abra o `.exe` no PE-bear** e veja a IAT. A `NtOpenProcess` **não** deve aparecer na IAT (porque foi resolvida via `GetProcAddress`). A `OpenProcess` também não (se você não a importou).
5. **Conclusão:** Se o `status` é `STATUS_SUCCESS` e a `NtOpenProcess` não está na IAT, você **entendeu** a API nativa.

---

## ⚠️ 7. O Que Pode Dar Errado (e Como Corrigir)

- **`GetProcAddress` retorna `NULL`:** verifique se o nome da função está correto (`NtOpenProcess`, não `OpenProcess`).
- **`status` é `STATUS_ACCESS_DENIED`:** você não tem permissão para abrir o processo alvo. Use um PID de um processo que você possa abrir (ex: o seu próprio).
- **O EDR vê:** chamar a API nativa diretamente **não** ignora o hook do EDR se o stub da `ntdll` não tiver sido desvinculado primeiro. O **Nível 2** remove apenas o sinal de importação estática — **não** o gancho. Além disso, a resolução de nomes `Nt*` via `GetProcAddress` é um **indicador comportamental**: EDRs que interceptam `GetProcAddress` ou `LdrGetProcedureAddress` podem observar a resolução.
- **Códigos de erro NTSTATUS nos logs:** processos que produzem códigos de status NT (em vez de códigos de erro Win32) estão usando APIs nativas — um sinal comportamental sutil.

---

## 📚 8. Para Ir Além (O Que Estudar Depois)

- **NT vs. ZW:** no modo de usuário, `NtOpenProcess` e `ZwOpenProcess` são **idênticos** (ambos apontam para o mesmo stub). No modo kernel, a distinção é importante. Para evasão em modo de usuário, use sempre `Nt*`.
- **Hierarquia de evasão (4 níveis):** estude os níveis 1 (Win32), 2 (Nt* via `GetProcAddress`), 3 (desvincular `ntdll` + `Nt*`), e 4 (syscall direto).
- **Unhooking ntdll:** estude como "desvincular" a `ntdll` (remover os hooks do EDR) para que o stub fique limpo.
- **Syscalls diretos:** estude como executar a instrução `syscall` diretamente, sem passar pela `ntdll`.

