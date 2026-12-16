# 📘 1.3 — Kernel Mode vs. User Mode e System Calls — Nível Iniciante

> **Objetivo:** Entender a divisão entre User Mode (Ring 3) e Kernel Mode (Ring 0), o que é uma system call, como o Windows passa de um modo para o outro, e por que isso importa para evasão de EDR.

---

## 🧩 1. O Que É User Mode e Kernel Mode? (Explicação para quem nunca ouviu falar)

O Windows separa a execução em **dois níveis de privilégio**:

- **User Mode (Ring 3):** onde rodam as aplicações (`.exe`), os serviços e as DLLs de usuário (`kernel32.dll`, `user32.dll`, etc.). O código aqui **não pode** acessar diretamente o hardware ou a memória do kernel.
- **Kernel Mode (Ring 0):** onde roda o **núcleo do Windows** (`ntoskrnl.exe`), o HAL (`hal.dll`) e os drivers (`.sys`). O código aqui tem acesso total ao hardware e à memória.

**Por que essa separação existe?**
- **Estabilidade:** se um aplicativo em User Mode travar, só ele morre. Se um driver em Kernel Mode travar, o sistema inteiro cai (BSOD).
- **Segurança:** o kernel valida permissões antes de permitir operações protegidas (ex: acessar outro processo).
- **Isolamento:** cada processo tem seu próprio espaço de memória. O espaço do kernel é protegido contra acesso de User Mode.

**Analogia:** User Mode é como um **passageiro** em um avião (não pode mexer nos controles). Kernel Mode é o **piloto** (pode mexer nos controles). Quando o passageiro precisa de algo (ex: abrir a janela), ele **pede** ao piloto (system call).

---

## 🧱 2. O Que Fica em Cada Modo (Passo a Passo)

**User Mode (Ring 3):**
- Aplicações e serviços.
- DLLs Win32: `kernel32.dll`, `KernelBase.dll`, `user32.dll`, `advapi32.dll`.
- `ntdll.dll`: contém os **stubs** das Native APIs (`Nt*`), que são usados para solicitar serviços ao kernel.

**Kernel Mode (Ring 0):**
- `ntoskrnl.exe`: o núcleo do Windows.
- `hal.dll`: Hardware Abstraction Layer.
- Drivers de kernel (`.sys`).

---

## 🧠 3. A Lógica: A System Call (A Transição)

Uma aplicação em User Mode **não pode** acessar diretamente recursos privilegiados. Quando precisa de uma operação protegida (ex: abrir um arquivo), ela faz uma **system call**.

**Fluxo para `CreateFileW`:**

```
Aplicação
   ↓
CreateFileW — API Win32
   ↓
ntdll.dll — NtCreateFile (Native API)
   ↓
syscall — transição para Ring 0
   ↓
KiSystemCall64 — entrada no kernel
   ↓
implementação do serviço no kernel
   ↓
retorno para User Mode
   ↓
resultado entregue à aplicação
```

**O que cada etapa faz:**
- **Aplicação:** chama `CreateFileW` (API Win32).
- **Win32:** a API `kernel32.dll` traduz a chamada para a Native API `NtCreateFile` em `ntdll.dll`.
- **`ntdll.dll`:** o stub prepara os argumentos (coloca o número do serviço em `EAX`, os argumentos em `RCX`, `RDX`, `R8`, `R9`), e executa a instrução **`syscall`**.
- **`syscall`:** transfere a execução para o **Kernel Mode** (Ring 0). O endereço de entrada está no registrador especial `MSR_LSTAR` (aponta para `KiSystemCall64`).
- **Kernel:** executa a implementação do serviço e retorna o resultado.
- **Retorno:** a execução volta para User Mode, e a aplicação recebe o resultado.

**Ponto importante:** a instrução `syscall` **só faz a transição**. Ela **não** contém a implementação da operação. Quem implementa é o kernel.

---

## 🔢 4. Registradores Usados em Syscalls (x64)

No x64, a convenção de chamada para syscalls usa estes registradores:

| Registrador | Uso |
| :--- | :--- |
| `EAX` / `RAX` | Número do serviço (syscall number). |
| `RCX` | Primeiro argumento. É sobrescrito pela instrução `syscall`. |
| `RDX` | Segundo argumento. |
| `R8` | Terceiro argumento. |
| `R9` | Quarto argumento. |
| `R10` | Cópia do valor original de `RCX` (para preservar o primeiro argumento). |
| Stack | Argumentos adicionais. |

**Exemplo:** Para `NtCreateFile`, o número do serviço vai em `EAX`, o primeiro argumento (o handle de saída) vai em `RCX`, o segundo (o caminho do arquivo) vai em `RDX`, etc.

**Atenção:** os números de syscall **mudam entre versões do Windows**. Não são fixos.

---

## 🗂️ 5. `ntdll.dll` e SSDT

- **`ntdll.dll`:** é a camada de User Mode que fornece os **stubs** das Native APIs. Cada stub prepara os argumentos, carrega o número do serviço em `EAX`, e executa `syscall`.
- **SSDT (System Service Descriptor Table):** é uma estrutura no kernel que relaciona o **número do serviço** à **rotina correspondente** no kernel. Quando o kernel recebe o número (via `EAX`), ele consulta a SSDT para saber qual função executar.

**Analogia:** `ntdll.dll` é como o **garçom** que anota o pedido (número do serviço) e leva para a cozinha (kernel). A SSDT é o **cardápio** que diz qual prato corresponde a qual número.

---

## 🛡️ 6. Relação com EDR e Monitoramento

O material destaca duas camadas de monitoramento:

- **Hooks em User Mode:** um EDR pode **instrumentar** (modificar) os stubs de `ntdll.dll` para observar ou controlar as chamadas **antes** de chegarem ao kernel. É como um **segurança** que revistas as pessoas na entrada do avião.
- **Mecanismos no Kernel:** o kernel pode ter **callbacks** e **telemetria** que observam eventos **independentemente** de um hook em User Mode. É como o **piloto** que vê tudo o que acontece no avião, mesmo que o segurança não tenha visto.

**Conclusão importante:** evitar um hook em `ntdll.dll` (ex: usando **direct syscalls**) **não** garante invisibilidade. A chamada ainda pode ser monitorada por mecanismos no kernel.

**Técnicas citadas:**
- **Direct Syscalls:** em vez de chamar o stub de `ntdll.dll`, o malware executa a instrução `syscall` diretamente, com o número do serviço em `EAX`. Isso evita o hook em User Mode.
- **Hell's Gate, Halo's Gate, Tartarus' Gate:** técnicas para **descobrir o número do syscall** em tempo de execução (já que os números mudam entre versões do Windows).

---

## 💻 7. O Código: Lendo o Número do Syscall (Exemplo Didático)

Este código **não** executa a syscall; apenas mostra como o número do syscall pode ser lido do stub de `ntdll.dll`.

```c
#include <windows.h>
#include <stdio.h>

int main() {
    // 1. Obtém o endereço da função NtCreateFile em ntdll.dll
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    FARPROC pNtCreateFile = GetProcAddress(hNtdll, "NtCreateFile");

    // 2. Lê os primeiros bytes da função (o stub)
    BYTE* stub = (BYTE*)pNtCreateFile;
    printf("Stub de NtCreateFile: ");
    for (int i = 0; i < 8; i++) {
        printf("%02X ", stub[i]);
    }
    printf("\n");

    // 3. O número do syscall geralmente está em um MOV EAX, <numero>
    // Exemplo: 4C 8B D1 B8 55 00 00 00 -> mov r10, rcx; mov eax, 0x55
    // O número está nos bytes 4-7 (little-endian)
    DWORD syscallNumber = *(DWORD*)(stub + 4);
    printf("Numero do syscall (estimado): 0x%X\n", syscallNumber);

    return 0;
}
```

**O que cada linha faz:**
- `GetModuleHandleA("ntdll.dll")` → obtém o handle do módulo `ntdll.dll` (já carregado no processo).
- `GetProcAddress(hNtdll, "NtCreateFile")` → obtém o endereço da função `NtCreateFile`.
- `stub[i]` → lê os primeiros 8 bytes da função (o stub).
- `*(DWORD*)(stub + 4)` → lê o número do syscall (os bytes 4-7 do stub, em little-endian).
- `printf` → imprime o número.

**Atenção:** o offset do número do syscall pode variar. O exemplo assume o padrão `4C 8B D1 B8 <numero>`, que é comum, mas **não é universal**. Ferramentas como o **Hell's Gate** fazem uma análise mais robusta.

---

## 🔬 8. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa. Anote o número do syscall impresso.
3. **Compare** com o valor esperado para a sua versão do Windows:
   - Abra o **WinDbg** ou o **x64dbg**.
   - Vá em `ntdll.dll` e desmonte `NtCreateFile`.
   - Veja o número do syscall no `MOV EAX, <numero>`.
   - Compare com o que o seu programa imprimiu.
4. **Conclusão:** Se os valores batem, você **entendeu** como o número do syscall é lido do stub.

---

## ⚠️ 9. O Que Pode Dar Errado (e Como Corrigir)

- **`GetProcAddress` retorna `NULL`:** verifique se o nome da função está correto (`NtCreateFile`, não `CreateFile`).
- **O número do syscall está errado:** o offset pode variar. Use uma ferramenta como o **Hell's Gate** ou o **x64dbg** para confirmar.
- **O EDR vê:** a leitura do stub é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware lê o stub e depois executa uma syscall direta, ele correlaciona.

---

## 📚 10. Para Ir Além (O Que Estudar Depois)

- **Direct Syscalls:** estude como executar a instrução `syscall` diretamente, sem passar pelo stub de `ntdll.dll`.
- **Hell's Gate / Halo's Gate / Tartarus' Gate:** estude como descobrir o número do syscall em tempo de execução.
- **SSDT:** estude a estrutura da System Service Descriptor Table no kernel.
- **EDR Hooks:** estude como os EDRs instrumentam `ntdll.dll` e como detectar hooks.
- **Kernel Callbacks:** estude os callbacks do kernel (ex: `PsSetCreateProcessNotifyRoutine`) que monitoram eventos independentemente de User Mode.

