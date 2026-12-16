# 📘 4.7 — Chamadas de Sistema Indiretas: RecycledGate — Nível Iniciante

> **Objetivo:** Entender o que é uma chamada de sistema indireta, por que as chamadas diretas (Hell's Gate, Halo's Gate, Disk-Based Gate) falham na verificação do endereço de retorno, e como o RecycledGate resolve isso executando a instrução `syscall` a partir da própria `ntdll.dll`. Escrito para quem nunca ouviu falar de syscall indireta, de gadget ou de endereço de retorno.

---

## 🧩 1. O Conceito (com suas palavras)

Nos módulos 4.4, 4.5 e 4.6, você viu técnicas para recuperar o **SSN** (o número da syscall) e executar a instrução `syscall` a partir do **seu próprio binário**. Todas elas têm uma **falha de detecção** comum: o **endereço de retorno** da syscall está no **seu binário** (ex: `MyLoader.exe+0x1234`), e **não** na `ntdll.dll`.

**Por que isso é um problema?**
Porque, quando a CPU executa `syscall` e transita para o kernel, ela **registra o endereço de retorno** (o endereço imediatamente após a `syscall`, onde a execução continua no User Mode). Técnicas avançadas de detecção (como o **ETW do kernel** e o **HookingNirvana**) **inspecionam esse endereço de retorno**. Se ele **não estiver dentro da `ntdll.dll`**, a chamada é **anômala** (software legítimo sempre emite syscalls a partir dos stubs da `ntdll`).

**A solução do RecycledGate:** em vez de executar `syscall` a partir do seu binário, o RecycledGate **encontra um gadget `syscall; ret` dentro da própria `ntdll.dll`** (em um stub limpo) e **salta** para esse endereço. A instrução `syscall` é executada **dentro da `ntdll.dll`**, e o endereço de retorno é um endereço **dentro da `ntdll.dll`**. Do ponto de vista do kernel, a chamada é **indistinguível** de um stub legítimo.

**Analogia:** Imagine que você quer fazer uma ligação, mas o governo monitora o **número de origem**. Se você ligar do seu celular (o seu binário), o governo vê que a ligação veio de um número suspeito. O RecycledGate é como **usar o telefone público da Microsoft** (a `ntdll.dll`): a ligação sai de um número legítimo, e o governo não desconfia.

---

## 🧠 2. A Lógica: Como o RecycledGate Funciona (Passo a Passo)

### 2.1 O Problema das Chamadas Diretas

Todas as técnicas anteriores (Hell's Gate, Halo's Gate, Disk-Based Gate) executam a instrução `syscall` a partir de um **trampolim** no **seu binário**:

```
Seu binário:
    mov r10, rcx
    mov eax, SSN
    syscall          ; <-- executada no seu binário
    ret              ; <-- endereço de retorno no seu binário (ANÔMALO)
```

O kernel vê: "a syscall veio de `MyLoader.exe+0x1234`" → **suspeito**.

### 2.2 A Solução: Reutilizar um Gadget da `ntdll`

O RecycledGate **examina a seção `.text` da `ntdll`** para encontrar um **gadget** `syscall; ret` (a sequência de bytes `0x0F 0x05 0xC3`) em um **stub limpo** (não hookado). Ele **salta** para esse endereço:

```
Seu binário:
    mov r10, rcx
    mov eax, SSN
    jmp <pRecycledGate>    ; <-- salta para o gadget na ntdll

ntdll.dll (gadget):
    syscall                ; <-- executada dentro da ntdll
    ret                    ; <-- endereço de retorno DENTRO da ntdll (LEGÍTIMO)
```

O kernel vê: "a syscall veio de `ntdll.dll+0xXXXX`" → **legítimo**.

### 2.3 O que é um Gadget?

Um **gadget** é uma sequência de bytes que termina em uma instrução de retorno (`ret`). No caso, o gadget é `syscall; ret` (`0x0F 0x05 0xC3`), que aparece no **final de cada stub `Nt*` limpo** na `ntdll`.

**Por que o gadget precisa estar em um stub limpo?**
Porque um stub **hookado** tem os primeiros bytes sobrescritos por um `JMP`. Embora os bytes `0x0F 0x05 0xC3` ainda existam fisicamente no stub, eles **não são acessíveis** como um caminho de gadget válido a partir do fluxo de execução normal. O RecycledGate procura o gadget em **stubs limpos** (encontrados durante a busca de vizinhos do Halo's Gate).

### 2.4 A Estrutura `Syscall`

| Campo | Tipo | Descrição |
| :--- | :--- | :--- |
| `dwSyscallNr` | `DWORD` | O SSN, recuperado via Hell's Gate / Halo's Gate. |
| `pRecycledGate` | `PVOID` | Endereço do gadget `syscall; ret` dentro da `ntdll`. |

Ambos os campos devem ser preenchidos antes da chamada. A função `getSyscall()` preenche os dois em uma única chamada.

### 2.5 As Funções Principais

| Função | O que faz |
| :--- | :--- |
| `getSyscall(dwHash, pSyscall)` | Resolve o SSN (Hell's Gate / Halo's Gate) e o gadget (`0x0F 0x05 0xC3`). |
| `PrepareSyscall(dwSyscallNr, pRecycledGate)` | Armazena o SSN e o endereço do gadget. |
| `DoSyscall(...)` | Executa a syscall: carrega o SSN em `EAX`, `mov r10, rcx`, e `JMP` para o gadget. |

**Restrição crítica:** nenhuma instrução pode ser executada entre `PrepareSyscall` e `DoSyscall`. Qualquer instrução que modifique registradores ou a pilha entre as duas chamadas **corromperá** a configuração da syscall.

### 2.6 O Algoritmo de Hash (djb2 + XOR)

Os nomes das funções **nunca** são armazenados como strings em texto claro. O RecycledGate usa o **djb2** com uma camada de **XOR**:

```
hash = djb2("NtCreateSection")
stored_hash = hash XOR 0x41424344
```

**Por que usar XOR no hash:** um hash djb2 bruto no binário poderia ser reconhecido e revertido por um analista. O XOR adiciona uma camada trivial, porém eficaz, que impede a reversão direta do hash para o nome sem o conhecimento da chave.

---

## 💻 3. O Código: RecycledGate (Linha por Linha)

Aqui estão as funções essenciais do curso, explicadas linha por linha.

### 3.1 `PrepareSyscall` — Armazena o SSN e o Gadget

```cpp
void PrepareSyscall(DWORD dwSyscallNr, PVOID pRecycledGate) {
    g_dwSyscallNr = dwSyscallNr;
    g_pRecycledGate = pRecycledGate;
}
```

**O que cada linha faz:**
- `g_dwSyscallNr = dwSyscallNr;` → armazena o SSN em uma variável global.
- `g_pRecycledGate = pRecycledGate;` → armazena o endereço do gadget em uma variável global.

### 3.2 `DoSyscall` — Executa a Syscall (Assembly x64)

```asm
DoSyscall PROC
    mov r10, rcx                  ; arg1 -> r10 (convenção NT)
    mov eax, g_dwSyscallNr        ; carrega o SSN
    jmp g_pRecycledGate           ; salta para o gadget na ntdll
DoSyscall ENDP
```

**O que cada linha faz:**
- `mov r10, rcx` → salva o primeiro argumento em `r10` (convenção NT).
- `mov eax, g_dwSyscallNr` → carrega o SSN em `EAX`.
- `jmp g_pRecycledGate` → **salta** para o gadget `syscall; ret` dentro da `ntdll`.

**Atenção:** o `JMP` (e não `CALL`) é usado porque o gadget termina em `ret`, que retorna para o **endereço de retorno** da syscall (dentro da `ntdll`). O `JMP` transfere o controle **sem** empilhar um endereço de retorno extra.

### 3.3 O Gadget `syscall; ret`

```
0x0F 0x05    syscall
0xC3         ret
```

**Onde está o gadget?** No **final** de cada stub `Nt*` limpo da `ntdll`. O RecycledGate examina os bytes do stub procurando a sequência `0x0F 0x05 0xC3`. Quando encontra, armazena o endereço do `0x0F` (o início da `syscall`) como `pRecycledGate`.

### 3.4 O Padrão de Uso

```cpp
Syscall sysNtCreateSection = { 0 };

// 1. Resolve o SSN e o gadget
if (getSyscall(0x916c6394, &sysNtCreateSection) == FAIL)
    goto exit;

// 2. Prepara a syscall (SSN + gadget)
PrepareSyscall(sysNtCreateSection.dwSyscallNr, sysNtCreateSection.pRecycledGate);

// 3. Executa a syscall (NENHUMA instrução entre Prepare e Do)
ntStatus = DoSyscall(&hSection, SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE,
                     NULL, &sizeBuffer, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
```

**O que cada linha faz:**
- `getSyscall(0x916c6394, &sysNtCreateSection)` → resolve o SSN e o gadget para `NtCreateSection` (o hash `0x916c6394` é o djb2 XOR `0x41424344`).
- `PrepareSyscall(...)` → armazena o SSN e o endereço do gadget.
- `DoSyscall(...)` → executa a syscall com os argumentos.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código do curso (x64, Visual Studio, com o assembly x64).
2. **Rode** o programa. Ele deve resolver a `NtCreateSection` pelo hash, encontrar o gadget, e executar a syscall.
3. **Use a ferramenta `syscall-detect`** (do repositório `jackullrich/syscall-detect`) para verificar se a syscall passa na verificação do endereço de retorno. O RecycledGate deve **passar**.
4. **Conclusão:** Se a ferramenta `syscall-detect` **não** acusar a syscall como anômala, você **entendeu** o RecycledGate.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **`getSyscall` retorna `FAIL`:** o stub está hookado e não há vizinho limpo. Use o **Halo's Gate** ou o **Disk-Based Gate** (que não depende de stubs limpos em memória).
- **O gadget não é encontrado:** verifique se o stub está limpo. Se o stub está hookado, o gadget pode não estar acessível.
- **O EDR vê:** o **padrão de análise do EAT** ainda está presente (o RecycledGate percorre a tabela de exportação da `ntdll`). A **varredura de gadget** (busca por `0x0F 0x05 0xC3`) pode ser detectada como um **padrão de varredura de memória PE**. A **análise comportamental de syscalls** não muda (o kernel ainda processa a syscall). **JMP para o interior da `ntdll`** (para o meio de um stub) é uma **violação do Control Flow Guard (CFG)** se o CFG estiver em vigor: o CFG verifica se as chamadas/saltos indiretos têm como alvo **pontos de entrada de função válidos**; saltar para o meio de um stub para atingir um gadget não é um alvo válido. EDRs compatíveis com CFG podem detectar isso.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **SysWhispers3:** estude a implementação de produção (gera o código assembly automaticamente, com suporte a chamadas indiretas).
- **HookingNirvana:** estude a técnica de detecção que o RecycledGate derrota.
- **CFG (Control Flow Guard):** estude como o CFG detecta o salto para o meio de um stub.
- **ETW-TI:** estude como o ETW do kernel registra o endereço de retorno da syscall.

