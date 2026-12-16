# 📘 1.2 — PEB e TEB (Process Environment Block & Thread Environment Block) — Nível Iniciante

> **Objetivo:** Entender o que são PEB e TEB, por que o Windows os cria, como acessá-los, e como o malware os usa para se esconder e encontrar APIs sem chamar o sistema. Escrito para quem nunca ouviu falar de PEB/TEB.

---

## 🧩 1. O Que São PEB e TEB? (Explicação para quem nunca ouviu falar)

Quando um programa roda no Windows, o sistema operacional precisa guardar informações sobre ele. Essas informações ficam em **duas estruturas**:

- **PEB (Process Environment Block):** uma estrutura **por processo**. Contém informações sobre o processo: onde está o executável, quais DLLs estão carregadas, qual é a linha de comando, etc.
- **TEB (Thread Environment Block):** uma estrutura **por thread** (uma thread é uma "linha de execução" dentro do processo). Contém informações sobre a thread: ID do processo (PID), ID da thread (TID), limites da stack, etc.

**Memorize:** PEB = processo; TEB = thread.

**Por que isso importa para você?**
Porque o PEB e o TEB são **pontos de entrada** para o malware. Através deles, o malware pode:
- Descobrir se está sendo **debugado** (via campo `BeingDebugged`).
- Encontrar **APIs do Windows** (via a lista de módulos carregados) **sem** usar a IAT (Import Address Table), o que é mais furtivo.
- Ler a **linha de comando** do processo para se comportar de forma diferente.

**Analogia:** O PEB é como o **RG** do processo (documento de identidade). O TEB é como o **RG** da thread.

---

## 🧱 2. Como Acessar PEB e TEB (Passo a Passo)

O Windows guarda um **ponteiro** para o TEB em um **registrador de segmento** da CPU:
- No **x64**, o registrador é **`GS`**. O offset `0x60` do `GS` aponta para o PEB.
- No **x86**, o registrador é **`FS`**. O offset `0x30` do `FS` aponta para o PEB.

**Tabela de acesso:**

| Informação | x64 | x86 |
| :--- | :--- | :--- |
| Endereço do TEB | `GS:[0x00]` | `FS:[0x00]` |
| Ponteiro para o PEB | `GS:[0x60]` | `FS:[0x30]` |
| TEB.Self | `GS:[0x30]` | `FS:[0x18]` |

**Exemplo em C/C++:**
```c
#ifdef _WIN64
    PPEB peb = (PPEB)__readgsqword(0x60);
#else
    PPEB peb = (PPEB)__readfsdword(0x30);
#endif

PTEB teb = NtCurrentTeb();
```

**O que cada linha faz:**
- `__readgsqword(0x60)` → lê 8 bytes no offset `0x60` do segmento `GS`. Esse valor é o **ponteiro para o PEB**.
- `__readfsdword(0x30)` → o mesmo, mas para x86 (lê 4 bytes no offset `0x30` do `FS`).
- `NtCurrentTeb()` → função do Windows que retorna o **ponteiro para o TEB** da thread atual.

---

## 🧠 3. A Estrutura do PEB (O Que Tem Dentro)

O PEB é uma estrutura grande. Os campos mais importantes para malware e engenharia reversa são:

| Offset (x64) | Campo | Para que serve |
| :--- | :--- | :--- |
| `+0x002` | `BeingDebugged` | `1` se o processo está sendo debugado; `0` se não. |
| `+0x010` | `ImageBaseAddress` | Endereço base do executável principal. |
| `+0x018` | `Ldr` | Ponteiro para a lista de módulos carregados (`PEB_LDR_DATA`). |
| `+0x020` | `ProcessParameters` | Ponteiro para os parâmetros do processo (linha de comando, diretório atual, etc.). |
| `+0x0BC` | `NtGlobalFlag` | Flags de comportamento do processo/heap. Pode indicar depuração. |
| `+0x120` | `OSBuildNumber` | Número do build do Windows. |

**Atenção:** os offsets podem mudar entre versões do Windows. Use ferramentas de depuração (WinDbg) para confirmar os offsets da versão analisada.

### 3.1 `BeingDebugged` (Offset `+0x002`)

Este campo é um **byte**. Se for `1`, o processo está marcado como depurado. A API `IsDebuggerPresent()` lê esse campo.

**Como o malware usa:** o malware lê `BeingDebugged`. Se for `1`, ele sabe que está sendo analisado e pode se auto-destruir ou dormir.

### 3.2 `NtGlobalFlag` (Offset `+0x0BC` no x64, `+0x068` no x86)

Este campo contém **flags** que o Windows define para o processo. Em cenários de depuração, algumas flags podem estar setadas:
- `FLG_HEAP_ENABLE_TAIL_CHECK` (`0x10`)
- `FLG_HEAP_ENABLE_FREE_CHECK` (`0x20`)
- `FLG_HEAP_VALIDATE_PARAMETERS` (`0x40`)

A combinação `0x70` (soma das três) pode indicar depuração. **Mas não é prova definitiva** — o comportamento varia conforme a versão do Windows e a configuração do processo.

### 3.3 `Ldr` (Offset `+0x018`)

O campo `Ldr` aponta para `PEB_LDR_DATA`, que contém **três listas** de módulos carregados:
- `InLoadOrderModuleList` — ordem de carregamento.
- `InMemoryOrderModuleList` — ordem em memória.
- `InInitializationOrderModuleList` — ordem de inicialização.

Cada entrada é uma `LDR_DATA_TABLE_ENTRY`, que contém:
- `DllBase` — endereço base do módulo.
- `EntryPoint` — ponto de entrada do módulo.
- `SizeOfImage` — tamanho da imagem.
- `FullDllName` — caminho completo.
- `BaseDllName` — nome do arquivo (ex: `kernel32.dll`).

**Por que o malware usa isso?**
Porque, percorrendo essa lista, o malware encontra o endereço base do `ntdll.dll` ou do `kernel32.dll` **sem precisar usar a IAT** (que é monitorada por EDRs). A partir do endereço base, ele pode encontrar funções específicas (como `LoadLibraryA`, `GetProcAddress`) e usá-las de forma furtiva.

### 3.4 `ProcessParameters` (Offset `+0x020`)

Aponta para `RTL_USER_PROCESS_PARAMETERS`, que contém:
- `ImagePathName` — caminho da imagem.
- `CommandLine` — linha de comando.
- `CurrentDirectory` — diretório atual.
- `Environment` — variáveis de ambiente.

**Por que o malware usa isso?**
Para ler a **linha de comando** do processo (ex: verificar se foi iniciado com um argumento específico) ou para se comportar de forma diferente conforme o caminho da imagem.

---

## 🧵 4. A Estrutura do TEB (O Que Tem Dentro)

O TEB contém informações da **thread**. Os campos mais importantes:

| Offset (x64) | Campo | Para que serve |
| :--- | :--- | :--- |
| `+0x000` | `NtTib` | Informações básicas da thread (inclui stack). |
| `+0x040` | `ClientId.UniqueProcess` | PID do processo. |
| `+0x048` | `ClientId.UniqueThread` | TID da thread. |
| `+0x060` | `ProcessEnvironmentBlock` | Ponteiro para o PEB. |
| `+0x068` | `LastErrorValue` | Valor consultado por `GetLastError()`. |
| `+0x100` | `TlsSlots` | Slots de Thread Local Storage. |

**O que o malware usa?**
- `ClientId` para saber o **PID** e o **TID** (útil para se auto-proteger ou para se comunicar com o C2).
- `ProcessEnvironmentBlock` para acessar o PEB (a partir do TEB).
- `LastErrorValue` para ler o último erro do sistema.

### 4.1 `NT_TIB` e a Stack

O início do TEB contém `NT_TIB`, que inclui:
- `StackBase` — limite superior da stack.
- `StackLimit` — limite inferior da stack.
- `Self` — ponteiro para o próprio TEB.

**Por que o malware usa isso?**
Para encontrar o **limite da stack** (útil em exploits de buffer overflow) ou para localizar o próprio TEB (via `Self`).

---

## 💻 5. O Código: Lendo o PEB e o TEB (Linha por Linha)

Aqui está um programa em C que lê o PEB, imprime o `BeingDebugged` e o `ImageBaseAddress`, e lê o TEB, imprimindo o PID e o TID.

```c
#include <windows.h>
#include <stdio.h>

int main() {
    // 1. Lê o ponteiro para o PEB (x64: GS:[0x60])
    PPEB peb = (PPEB)__readgsqword(0x60);

    // 2. Lê o campo BeingDebugged (offset 0x02)
    printf("BeingDebugged: %d\n", peb->BeingDebugged);

    // 3. Lê o ImageBaseAddress (offset 0x10)
    printf("ImageBaseAddress: %p\n", peb->ImageBaseAddress);

    // 4. Lê o Ldr (offset 0x18)
    printf("Ldr: %p\n", peb->Ldr);

    // 5. Lê o ponteiro para o TEB
    PTEB teb = NtCurrentTeb();

    // 6. Lê o PID e o TID (ClientId)
    printf("PID: %lu\n", (unsigned long)teb->ClientId.UniqueProcess);
    printf("TID: %lu\n", (unsigned long)teb->ClientId.UniqueThread);

    // 7. Lê o ponteiro para o PEB a partir do TEB (offset 0x60)
    PPEB pebFromTeb = (PPEB)teb->ProcessEnvironmentBlock;
    printf("PEB (via TEB): %p\n", pebFromTeb);

    return 0;
}
```

**O que cada linha faz:**
- `__readgsqword(0x60)` → lê o ponteiro para o PEB.
- `peb->BeingDebugged` → lê o campo no offset `0x02`.
- `peb->ImageBaseAddress` → lê o campo no offset `0x10`.
- `peb->Ldr` → lê o campo no offset `0x18`.
- `NtCurrentTeb()` → retorna o ponteiro para o TEB.
- `teb->ClientId.UniqueProcess` → lê o PID (offset `0x40`).
- `teb->ClientId.UniqueThread` → lê o TID (offset `0x48`).
- `teb->ProcessEnvironmentBlock` → lê o ponteiro para o PEB (offset `0x60`).

---

## 🔬 6. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa. Anote os valores:
   - `BeingDebugged` (deve ser `0` se você não estiver com um debugger anexado).
   - `ImageBaseAddress` (deve ser um endereço como `0x7FF...`).
   - `PID` e `TID` (devem ser números).
3. **Abra o x64dbg** e anexe ao processo (`File → Attach`).
4. **Rode** o programa de novo. O `BeingDebugged` deve mudar para `1`.
5. **Compare** o `ImageBaseAddress` com o endereço base do executável no x64dbg (deve ser o mesmo).
6. **Conclusão:** Se os valores batem, você **entendeu** o PEB e o TEB.

---

## ⚠️ 7. O Que Pode Dar Errado (e Como Corrigir)

- **Erro de compilação:** `PPEB` ou `PTEB` não definidos → inclua `<winternl.h>` ou `<windows.h>`.
- **`BeingDebugged` não muda:** Verifique se o x64dbg está realmente anexado ao processo.
- **`Ldr` é `NULL`:** Em processos muito iniciais (antes da inicialização do PEB), o `Ldr` pode ser `NULL`. Em processos normais, não é.
- **O EDR vê:** A leitura do PEB é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware lê o PEB e depois faz algo suspeito, ele correlaciona.

---

## 📚 8. Para Ir Além (O Que Estudar Depois)

- **PEB_LDR_DATA:** Estude a estrutura `Ldr` para entender como enumerar os módulos carregados.
- **LDR_DATA_TABLE_ENTRY:** Estude os campos de cada entrada da lista de módulos (DllBase, EntryPoint, SizeOfImage, FullDllName, BaseDllName).
- **RTL_USER_PROCESS_PARAMETERS:** Estude a estrutura `ProcessParameters` para ler a linha de comando e o diretório atual.
- **Anti-Debug:** Estude outras técnicas de anti-debug (check de `NtGlobalFlag`, `HeapFlags`, etc.).
- **PEB Walk:** Estude como o malware percorre a lista de módulos do PEB para encontrar APIs sem usar a IAT.
