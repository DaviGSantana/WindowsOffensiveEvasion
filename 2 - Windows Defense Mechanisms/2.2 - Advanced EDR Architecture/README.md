# 📘 2.2 — Advanced EDR Architecture (Tiers of Detection) — Nível Iniciante

> **Objetivo:** Entender como um EDR (Endpoint Detection and Response) funciona por dentro. Vamos explicar as 6 camadas de detecção, o que cada uma vê, e por que "burlar uma camada" não significa "ficar invisível". Escrito para quem nunca ouviu falar de EDR.

---

## 🧩 1. O Que É um EDR? (Explicação para quem nunca ouviu falar)

Um **EDR (Endpoint Detection and Response)** é um software de segurança que fica rodando no computador e **monitora tudo** o que acontece: processos criados, arquivos modificados, conexões de rede, scripts executados, etc. O objetivo é **detectar** atividades suspeitas e **responder** (bloquear, matar o processo, alertar).

**Por que isso importa para você?**
Porque, para entender evasão, você precisa entender **o que o EDR vê**. Se você sabe quais camadas existem, você sabe **onde** o EDR está olhando — e **onde** ele não está.

**Analogia:** O EDR é como um **sistema de segurança de um prédio**. Ele tem câmeras (User Mode), sensores de porta (AMSI), alarmes de janela (Kernel Callbacks), detectores de fumaça (ETW), catracas (Minifilter/WFP) e uma central de monitoramento (Cloud). Você pode desligar uma câmera, mas o alarme da janela ainda vai disparar.

---

## 🧱 2. As 6 Camadas de Detecção (Passo a Passo)

Um EDR usa **múltiplas camadas** de monitoramento. Cada camada tem uma **fonte de visibilidade** diferente.

| Tier | Tecnologia | O que monitora |
| :--- | :--- | :--- |
| **1** | Userland Hooks | Chamadas de API em User Mode. |
| **2** | AMSI | Conteúdo de scripts antes/durante a execução. |
| **3** | Kernel Callbacks | Eventos de processos, threads, imagens e Registry. |
| **4** | ETW-TI | Telemetria de segurança do Windows. |
| **5** | Minifilter / WFP | Operações de arquivos e atividades de rede. |
| **6** | Cloud Sensor Fusion | Correlação de eventos na nuvem. |

**Ideia essencial:** contornar **uma** camada não significa ficar invisível para o EDR. As camadas são **complementares**.

---

### 🎯 Tier 1 — Userland Hooks (As "Câmeras")

O EDR injeta uma **DLL** nos processos e **instrumenta** (modifica) funções de APIs, inclusive os **stubs** da `ntdll.dll`.

**O que ele vê:**
- Os **argumentos** das chamadas (ex: o caminho do arquivo que você está abrindo).
- As **operações** antes da transição para o Kernel.
- O **comportamento** das APIs relevantes.

**Limitação:** atua em **User Mode**. Não vê o que acontece no Kernel.

**Como o malware tenta contornar:** usando **direct syscalls** (executar a instrução `syscall` diretamente, sem passar pelo stub da `ntdll.dll` que está hookado).

---

### 🎯 Tier 2 — AMSI (Os "Sensores de Porta")

O **AMSI (Antimalware Scan Interface)** permite que aplicações **submetam conteúdo** para inspeção antimalware. É especialmente relevante para:
- **PowerShell**
- **JScript**
- **VBA**
- Outros conteúdos suportados por aplicações integradas.

**O que ele vê:** o **conteúdo** do script (o texto do PowerShell, por exemplo) **antes** ou **durante** a execução.

**O que lembrar:** AMSI inspeciona conteúdo **submetido pela aplicação**. Não é um monitor universal de todas as operações do Windows.

**Como o malware tenta contornar:** fazendo **patch** da função `AmsiScanBuffer` (que o AMSI usa para escanear) para que ela retorne "limpo" (AMSI bypass).

---

### 🎯 Tier 3 — Kernel Callbacks (Os "Alarmes de Janela")

São **mecanismos de notificação** do Kernel para que componentes de segurança acompanhem eventos. As principais funções:

| Callback | Finalidade |
| :--- | :--- |
| `PsSetCreateProcessNotifyRoutine` | Notificações de **processos** criados. |
| `PsSetLoadImageNotifyRoutine` | Notificações de **imagens** (DLLs, EXEs) carregadas. |
| `PsSetCreateThreadNotifyRoutine` | Notificações de **threads** criadas. |
| `ObRegisterCallbacks` | Operações sobre **objetos** (processos, threads). |
| `CmRegisterCallback` | Operações relacionadas ao **Registry**. |

**O que ele vê:** a criação de processos, o carregamento de imagens, a criação de threads, o acesso a objetos, e as operações no Registry. **Tudo isso no Kernel Mode.**

**O que lembrar:** callbacks permitem monitoramento em **Kernel Mode**, **independentemente** de um hook em User Mode. Se você contorna o Tier 1, o Tier 3 ainda vê.

---

### 🎯 Tier 4 — ETW-TI (Os "Detectores de Fumaça")

O **ETW (Event Tracing for Windows)** é uma infraestrutura de **telemetria** do Windows. O **ETW Threat Intelligence (ETW-TI)** fornece eventos relevantes para soluções de segurança.

**O que ele vê:** determinadas operações relacionadas a **processos**, **memória** e outras atividades relevantes.

**O que lembrar:** ETW-TI é uma fonte de telemetria **diferente** dos hooks de API e dos callbacks. É uma camada **independente**.

**Como o malware tenta contornar:** fazendo **patch** da função `EtwEventWrite` (que envia os eventos) para que ela não faça nada (ETW bypass). Mas, como o Tier 3 (Kernel Callbacks) é independente, o bypass do ETW não cega o EDR.

---

### 🎯 Tier 5 — Minifilter / WFP (As "Catracas")

Essa camada amplia o monitoramento para **arquivos** e **rede**.

- **Minifilter:** usa a infraestrutura Filter Manager. Observa operações do **sistema de arquivos** (criação, leitura, escrita de arquivos).
- **WFP (Windows Filtering Platform):** infraestrutura de **filtragem de rede** do Windows. Permite inspecionar e controlar **tráfego** em pontos definidos da pilha de rede.

**O que lembrar:**
- Minifilter = **arquivos**.
- WFP = **rede**.

**Como o malware tenta contornar:** é difícil. Minifilters e WFP rodam no Kernel. O malware em User Mode não consegue "desligar" essas camadas sem privilégios de Kernel (ex: BYOVD).

---

### 🎯 Tier 6 — Cloud Sensor Fusion (A "Central de Monitoramento")

Os eventos coletados nos endpoints são enviados para a **nuvem** do fornecedor do EDR. A nuvem **correlaciona** informações de diferentes fontes.

**O que ele vê:**
- **Sequências** de comportamento (ex: "processo A criou B, que modificou C, que conectou a D").
- **Relações** entre processos e eventos.
- **Atividades** em diferentes dispositivos.
- **Indicadores de comprometimento** (IOCs).

**O que lembrar:** a nuvem **correlaciona** os sinais coletados. Ela **não substitui** o monitoramento local. Mesmo que você contorne o Tier 1, o Tier 6 pode ver a **sequência** de eventos e detectar o comportamento suspeito.

---

## 🧠 3. Como as Camadas Trabalham Juntas (Exemplo Prático)

Imagine um processo que **executa um script**, **cria outro processo**, **modifica um arquivo** e **estabelece uma conexão de rede**.

| Atividade | Camadas que podem observar |
| :--- | :--- |
| Execução de script | **Tier 1** (Userland Hooks) e **Tier 2** (AMSI). |
| Criação de processo | **Tier 1** (Userland Hooks) e **Tier 3** (Kernel Callbacks). |
| Operações de memória | **Tier 1** (Userland Hooks) e **Tier 4** (ETW-TI). |
| Modificação de arquivo | **Tier 1** (Userland Hooks) e **Tier 5** (Minifilter). |
| Conexão de rede | **Tier 1** (Userland Hooks) e **Tier 5** (WFP). |
| Correlação dos eventos | **Tier 6** (Cloud Sensor Fusion). |

**Ponto importante:** a capacidade de detecção depende da **implementação**, **configuração** e **telemetria** disponível no produto. Nem todo EDR tem todas as camadas ativas.

---

## 🛡️ 4. Proteção do Próprio EDR (As "Fechaduras")

O EDR também precisa **proteger seus próprios componentes** contra adulteração. As principais tecnologias:

- **PPL (Protected Process Light):** mecanismo do Windows que aplica restrições de acesso a **processos protegidos**. Dificulta que processos sem o nível de proteção adequado **manipulem** ou **terminem** o agente do EDR.
- **Tamper Protection:** recurso de proteção contra **alterações não autorizadas** em configurações e componentes de segurança.
- **KDP (Kernel Data Protection):** recurso do Windows que protege determinadas regiões de memória do Kernel contra **modificações não autorizadas**.

**O que lembrar:** essas tecnologias **dificultam** a adulteração do EDR e de seus componentes. Um malware que tenta matar o processo do EDR (via `TerminateProcess`) vai falhar se o processo estiver protegido por PPL.

---

## 💻 5. O Código: Lendo o Nível de Proteção de um Processo (Exemplo Didático)

Este código verifica se um processo está protegido por **PPL** (Protected Process Light).

```c
#include <windows.h>
#include <stdio.h>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Uso: %s <PID>\n", argv[0]);
        return 1;
    }

    // 1. Abre o processo com permissão de consulta
    DWORD pid = atoi(argv[1]);
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        printf("Erro ao abrir o processo (PID %lu).\n", pid);
        return 1;
    }

    // 2. Consulta o nível de proteção
    DWORD protectionLevel = 0;
    DWORD returnLength = 0;
    NTSTATUS status = NtQueryInformationProcess(
        hProcess,
        ProcessProtectionInformation, // 0x3D
        &protectionLevel,
        sizeof(protectionLevel),
        &returnLength
    );

    if (status != 0) {
        printf("Erro ao consultar o nivel de protecao (status 0x%X).\n", status);
        CloseHandle(hProcess);
        return 1;
    }

    // 3. Interpreta o nível de proteção
    BYTE type = protectionLevel & 0xFF;
    BYTE signer = (protectionLevel >> 8) & 0xFF;
    printf("Tipo: %d, Signer: %d\n", type, signer);
    if (type == 0) printf("Processo NAO protegido.\n");
    else if (type == 1) printf("Processo protegido (PPL).\n");
    else if (type == 2) printf("Processo protegido (PP).\n");

    CloseHandle(hProcess);
    return 0;
}
```

**O que cada linha faz:**
- `OpenProcess` → abre o processo com permissão de consulta.
- `NtQueryInformationProcess(..., ProcessProtectionInformation, ...)` → consulta o nível de proteção.
- `protectionLevel & 0xFF` → extrai o tipo de proteção (0 = não protegido, 1 = PPL, 2 = PP).
- `(protectionLevel >> 8) & 0xFF` → extrai o signer (quem assinou o processo).
- `printf` → imprime o nível.

---

## 🔬 6. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa passando o PID de um processo comum (ex: `notepad.exe`). Anote o resultado (deve ser "NAO protegido").
3. **Rode** o programa passando o PID do processo do **Windows Defender** (`MsMpEng.exe`). Anote o resultado (deve ser "PPL").
4. **Conclusão:** Se os valores batem, você **entendeu** o PPL e como o EDR se protege.

---

## ⚠️ 7. O Que Pode Dar Errado (e Como Corrigir)

- **`OpenProcess` falha:** o processo pode estar protegido (PPL) e você não tem permissão para abri-lo. Use `PROCESS_QUERY_LIMITED_INFORMATION`.
- **`NtQueryInformationProcess` falha:** verifique se o `ProcessProtectionInformation` (0x3D) está correto para a sua versão do Windows.
- **O EDR vê:** a consulta ao nível de proteção é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware consulta o nível de proteção e depois tenta matar o processo, ele correlaciona.

---

## 📚 8. Para Ir Além (O Que Estudar Depois)

- **Userland Hooks:** estude como o EDR injeta a DLL e instrumenta as APIs (ex: `Detours`, `MinHook`).
- **AMSI Bypass:** estude como o malware faz o patch da `AmsiScanBuffer` para evitar a detecção.
- **Kernel Callbacks:** estude como o EDR registra os callbacks (`PsSetCreateProcessNotifyRoutine`, etc.) e como o malware tenta contornar (ex: `BYOVD`).
- **ETW Bypass:** estude como o malware faz o patch da `EtwEventWrite` para evitar a telemetria.
- **PPL Bypass:** estude como o malware tenta contornar o PPL (ex: `BYOVD` para matar o processo protegido no Kernel).

