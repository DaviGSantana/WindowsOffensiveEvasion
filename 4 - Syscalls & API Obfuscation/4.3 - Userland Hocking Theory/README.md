# 📘 4.3 — Teoria de Hooking no Espaço do Usuário — Nível Iniciante

> **Objetivo:** Entender o que é hooking de API, por que os EDRs/AVs usam hooks na `ntdll.dll`, como o hook é instalado (patch JMP + trampolim), o que o EDR inspeciona, e por que isso importa para evasão. Escrito para quem nunca ouviu falar de hooking ou de ntdll.

---

## 🧩 1. O Conceito (com suas palavras)

Um **EDR (Endpoint Detection and Response)** ou antivírus precisa **monitorar** o que os programas estão fazendo: criar processos, alocar memória, ler arquivos, conectar à rede. Mas como ele faz isso em **tempo real**, sem que o programa perceba?

A resposta é o **hooking**: o EDR **modifica** as funções do Windows (especificamente as funções da `ntdll.dll`) para que, quando um programa as chame, a execução **passe primeiro pelo código do EDR**, que **inspeciona** os argumentos e decide se **permite** ou **bloqueia**.

**O que é a `ntdll.dll`?** É a **camada mais baixa** do modo usuário. Todas as APIs do Windows (Win32, COM, .NET, PowerShell, WMI) **eventualmente** passam pela `ntdll.dll` para fazer a **system call** (a transição para o kernel). Por isso, a `ntdll.dll` é o **ponto único** de interceptação: se o EDR hooka a `ntdll`, ele vê **tudo**.

**Por que isso importa para você?**
Porque, para evadir o EDR, você precisa **contornar** esses hooks. As técnicas de evasão (unhooking, direct syscalls, indirect syscalls) são todas formas de **ignorar** ou **remover** os hooks da `ntdll`.

**Analogia:** O hook é como um **segurança** na porta da cozinha. Toda vez que você quer entrar (chamar uma API), o segurança te revistа (inspeciona os argumentos). Para evadir, você pode: (a) **despedir o segurança** (unhooking), (b) **entrar pela janela** (direct syscall), ou (c) **usar um disfarce** (indirect syscall).

---

## 🧠 2. A Lógica: Como o Hooking Funciona (Passo a Passo)

### 2.1 A Cadeia de Chamadas da API

```
Application code (any EXE or DLL)
        |
        v
Win32 API wrappers (kernel32.dll, user32.dll, advapi32.dll, ...)
        |
        v  "Calls NtXxx equivalents"
ntdll.dll  <-- THE HOOK POINT
        |
        v  "syscall instruction"
Windows Kernel (ring 0)
```

**O que cada camada faz:**
- **Application code:** o seu programa (ex: `VirtualAllocEx`).
- **Win32 API wrappers:** `kernel32.dll` (o wrapper).
- **ntdll.dll:** os **stubs** das Native APIs (`NtAllocateVirtualMemory`, etc.). É aqui que o EDR coloca os hooks.
- **Windows Kernel:** a implementação real (Ring 0).

### 2.2 Como o Hook é Instalado (Patch JMP)

O EDR **sobrescreve os primeiros bytes** da função de destino na `ntdll.dll` com um **JMP** (salto incondicional) para o código do EDR.

**Patch x64 (5 bytes):**
```
E9 XX XX XX XX    JMP [relative 32-bit offset to hook handler]
```

**Exemplo:** antes do hook, a `NtAllocateVirtualMemory` é:
```
4C 8B D1             mov r10, rcx
B8 18 00 00 00       mov eax, 0x18
F6 04 25 08 03 FE 7F test byte ptr [7FFE0308h], 1
75 03                jne ...
0F 05                syscall
C3                   ret
```

Depois do hook:
```
E9 AB CD EF 12       JMP 0x12EFCDAB (-> VendorEDR.dll!HookNtAllocateVirtualMemory)
[original bytes 5..N: overwritten or moved to trampoline]
```

**O que isso faz:** quando `VirtualAllocEx` é chamada, a execução **nunca chega** à instrução `syscall`. Ela é imediatamente redirecionada para a **função de análise do EDR**.

### 2.3 O Trampolim (Trampoline)

Um hook que **só intercepta** e **não** deixa a função original rodar **quebraria** o programa. Por isso, o EDR cria um **trampolim**: um pequeno buffer que contém os **bytes originais** sobrescritos, seguido por um **JMP de volta** para o corpo da função original.

```
VendorEDR_Trampoline_NtAllocateVirtualMemory:
4C 8B D1             mov r10, rcx          ; bytes originais [0..4]
B8 18 00 00 00       mov eax, 0x18         ; bytes originais [5..9]
E9 XX XX XX XX       JMP [back to NtAllocateVirtualMemory+10]
```

**Quando o EDR decide permitir**, ele salta para o trampolim, que executa os bytes originais e **volta** para o resto da função `ntdll`. Do ponto de vista do kernel, a syscall chega **normalmente**.

### 2.4 O Que o EDR Inspeciona (ex: `NtAllocateVirtualMemory`)

| Argumento | Sinalizador marcado | Por quê? |
| :--- | :--- | :--- |
| `ProcessHandle` | É um processo diferente? | Alocação entre processos é um padrão de alto risco. |
| `Protect` | É `PAGE_EXECUTE_READWRITE` (0x40)? | RWX = indicador clássico de preparação de shellcode. |
| `Protect` | É `PAGE_EXECUTE_WRITECOPY` (0x80)? | Menos comum, mas com a mesma preocupação. |
| `AllocationType` | É `MEM_COMMIT`? | Memória RWX alocada = alerta vermelho imediato. |
| Pilha de chamadas | O endereço de retorno está em uma DLL assinada conhecida? | Endereço de retorno na memória anônima = chamador do shellcode. |

**Regra:** se `ProcessHandle` for um processo diferente **E** `Protect` for `PAGE_EXECUTE_READWRITE`, a maioria dos EDRs **bloqueia** ou **alerta**.

### 2.5 O Que o Handler do Hook Faz

1. **Salva os registros** (preserva a convenção de chamada).
2. **Inspeciona os argumentos** (os argumentos estão na pilha ou nos registradores).
3. **Analisa a pilha de chamadas** (a cadeia de endereços de retorno está em módulos assinados ou em shellcode?).
4. **Verifica as permissões de memória do chamador** (o ponteiro de instrução está em uma região anônima RWX?).
5. **Consulta as regras do fornecedor** (compara com assinaturas comportamentais).
6. **Toma uma decisão:** permitir (chama o trampolim), bloquear (retorna `STATUS_ACCESS_DENIED`), ou alertar (registra e permite).

### 2.6 Funções `ntdll` Comumente Interceptadas

| Função | Equivalente Win32 | Por que está hookada |
| :--- | :--- | :--- |
| `NtAllocateVirtualMemory` | `VirtualAlloc`, `VirtualAllocEx` | Alocação de memória (RWX, entre processos). |
| `NtWriteVirtualMemory` | `WriteProcessMemory` | Escrita de shellcode entre processos. |
| `NtCreateThreadEx` | `CreateRemoteThread`, `CreateThread` | Injeção de thread. |
| `NtQueueApcThread` / `NtQueueApcThreadEx2` | `QueueUserAPC` | Injeção de APC. |
| `NtMapViewOfSection` | `MapViewOfFile` | Injeção baseada em seções. |
| `NtOpenProcess` | `OpenProcess` | Acesso ao processo para qualquer operação. |
| `NtReadVirtualMemory` | `ReadProcessMemory` | Leituras de memória entre processos (dump de LSASS, PEB walk). |
| `NtUnmapViewOfSection` | `UnmapViewOfFile` | Process Hollowing (desmapeamento de código legítimo). |
| `LdrLoadDll` | `LoadLibrary` | Carregamento de DLL. |
| `NtCreateFile` | `CreateFile` | Operações com arquivos. |
| `NtResumeThread` | `ResumeThread` | Finalização de injeção de processo. |
| `NtProtectVirtualMemory` | `VirtualProtect` | Alterar a memória de RW para RX após escrever o shellcode. |

### 2.7 Por Que os Hooks São Detectáveis

O patch JMP **modifica bytes** de uma DLL assinada da Microsoft. Os bytes da `ntdll.dll` **no disco** (`C:\Windows\System32\ntdll.dll`) **diferem** dos bytes **na memória** (em qualquer processo interceptado).

**Um processo que mapeia uma nova cópia da `ntdll` do disco e a compara byte a byte com a cópia na memória** encontra exatamente quais funções estão interceptadas — as funções interceptadas mostram `E9 xx xx xx xx` (opcode JMP) no byte 0, em vez do prólogo original.

**Base das técnicas de evasão:**
- **Cópia nova do NTDLL:** mapear uma nova cópia do `ntdll.dll` do disco, ignorando os hooks.
- **Peruna's Fart:** percorrer os módulos carregados, encontrar o `ntdll` no disco e restaurar os bytes originais na memória.
- **Direct syscalls:** definir os números de syscall e emitir a instrução `syscall` diretamente, sem chamar a `ntdll`.
- **Indirect syscalls:** recuperar o número da syscall do stub `ntdll` real, mas executar a instrução `syscall` a partir do seu próprio código.

### 2.8 Hooks Não São o Único Canal de Detecção

| Canal | O que fornece | Ignorável por unhooking? |
| :--- | :--- | :--- |
| **Hooks de espaço do usuário** | Inspeção de chamadas de API em tempo real. | Sim (unhooking). |
| **ETW** | Fluxo de eventos em modo kernel (criação de processos, carregamento de imagens, eventos de memória). | **Não** (roda no kernel). |
| **Kernel Callbacks** | Notificações do kernel para eventos de processo/thread/imagem. | **Não** (apenas o kernel). |
| **AMSI** | Inspeção do conteúdo do script antes da execução. | Tópico de bypass separado. |
| **Minifiltros** | Monitoramento do sistema de arquivos. | **Não** (apenas o kernel). |
| **Memory scanning** | Varredura periódica da memória do processo em busca de padrões de shellcode. | Tópico separado. |

**Conclusão:** remover os hooks de espaço do usuário **silencia** o canal de inspeção de API em tempo real, mas **não** silencia o ETW, os callbacks do kernel, o AMSI, os minifiltros ou o memory scanning.

---

## 💻 3. O Código (Exemplo Didático de Detecção de Hook)

Você pode **detectar** se uma função da `ntdll` está hookada comparando os bytes em memória com os bytes do disco.

```cpp
#include <windows.h>
#include <stdio.h>

// Função que compara os primeiros bytes de uma função em memória
// com os bytes do disco (ntdll.dll).
bool IsFunctionHooked(const char* functionName) {
    // 1. Obtém o endereço da função na memória
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    FARPROC pFunc = GetProcAddress(hNtdll, functionName);
    if (!pFunc) return false;

    // 2. Lê os primeiros bytes da função em memória
    BYTE memBytes[5];
    memcpy(memBytes, (void*)pFunc, 5);

    // 3. Verifica se o primeiro byte é 0xE9 (JMP)
    return (memBytes[0] == 0xE9);
}

int main() {
    const char* functions[] = {
        "NtAllocateVirtualMemory",
        "NtWriteVirtualMemory",
        "NtCreateThreadEx",
        "NtOpenProcess"
    };

    for (const char* func : functions) {
        printf("%s: %s\n", func, IsFunctionHooked(func) ? "HOOKED" : "clean");
    }

    return 0;
}
```

**O que cada linha faz:**
- `GetModuleHandleA("ntdll.dll")` → obtém o handle da `ntdll`.
- `GetProcAddress(hNtdll, functionName)` → obtém o endereço da função.
- `memcpy(memBytes, (void*)pFunc, 5)` → lê os 5 primeiros bytes da função.
- `memBytes[0] == 0xE9` → verifica se o primeiro byte é `0xE9` (opcode `JMP`). Se for, a função está hookada.

**O que esperar:** no seu processo, **todas** as funções da `ntdll` estarão hookadas (se o EDR estiver ativo). O programa deve imprimir `HOOKED` para todas.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa **com o EDR ativo**. Anote o resultado (deve ser `HOOKED` para todas as funções).
3. **Rode** o programa **com o EDR desativado** (ou em uma máquina limpa). O resultado deve ser `clean` para todas.
4. **Conclusão:** Se o programa detecta `HOOKED` com o EDR ativo e `clean` sem ele, você **entendeu** o hooking.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **`GetProcAddress` retorna `NULL`:** verifique se o nome da função está correto.
- **O resultado é `clean` mesmo com o EDR ativo:** o EDR pode estar usando **inline hooks** (modificação no meio da função) em vez de **patch JMP** no início. Nesse caso, o primeiro byte não é `0xE9`.
- **O EDR vê:** a técnica de **detecção** de hooks (comparar bytes) é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware detecta hooks e depois tenta **deshookar** (unhooking), ele correlaciona.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Unhooking ntdll:** estude como "desvincular" a `ntdll` (mapear uma cópia nova do disco, ou restaurar os bytes originais).
- **Direct syscalls:** estude como executar a instrução `syscall` diretamente, sem passar pela `ntdll`.
- **Indirect syscalls:** estude como recuperar o número da syscall do stub `ntdll` real, mas executar a instrução `syscall` a partir do seu próprio código.
- **ETW e Kernel Callbacks:** estude os outros canais de detecção que **não** são afetados pelo unhooking.

