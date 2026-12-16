# 📘 5.12 — Primitivas de Injeção no Espaço do Usuário (Implementações Personalizadas) — Nível Iniciante

> **Objetivo:** Entender o que são as primitivas de injeção personalizadas, por que as APIs padrão (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`) são detectadas, e como implementar alternativas que quebram o padrão. Escrito para quem nunca ouviu falar de primitivas, de EDRs ou de injeção de processos.

---

## 🧩 1. O Conceito (com suas palavras)

A **injeção de processo clássica** segue uma sequência **previsível**:

```
VirtualAllocEx    -> NtAllocateVirtualMemory   (aloca memória RWX)
WriteProcessMemory -> NtWriteVirtualMemory      (escreve o shellcode)
CreateRemoteThread -> NtCreateThreadEx          (dispara a execução)
```

Essa sequência **não muda há décadas**. Cada um desses passos é um **sinal conhecido** pelos EDRs (Endpoint Detection and Response):

| API padrão | Por que os EDRs detectam? |
| :--- | :--- |
| `VirtualAllocEx` com RWX | Nova região executável `MEM_PRIVATE` — IOC do scanner de memória, ETW-TI. |
| `WriteProcessMemory` | Registros ETW-TI: PID do alvo, endereço, tamanho gravado. |
| `CreateRemoteThread` | Callback `PsSetCreateThreadNotifyRoutine`; registros ETW-TI do endereço inicial. |
| `LoadLibrary`/`LdrLoadDll` | Callback `PsSetLoadImageNotifyRoutine`; DLL visível na lista de módulos. |
| `ReadProcessMemory` | ETW-TI monitora leituras direcionadas ao LSASS e a processos protegidos. |

**A solução:** implementar **primitivas personalizadas** que alcançam o **mesmo resultado** por meio de um **mecanismo diferente**, produzindo uma **assinatura comportamental distinta**. A regra de detecção precisa ser **reescrita especificamente** para a alternativa.

**Analogia:** A injeção clássica é como **entrar em uma casa pela porta da frente** (todo mundo vê). As primitivas personalizadas são como **entrar pela janela, pelo porão, ou pelo telhado** — cada uma é uma forma diferente de entrar, e cada uma exige uma regra de detecção diferente.

---

## 🧠 2. A Lógica: As 5 Primitivas Personalizadas (Passo a Passo)

### 2.1 `ReadMemoryRtlQueryDepthSList` — Primitiva de Leitura

**Substitui:** `NtReadVirtualMemory` / `ReadProcessMemory`.

**O problema com o padrão:** o ETW-TI registra todas as chamadas `NtReadVirtualMemory` com o PID de destino, o endereço de origem e o tamanho. A leitura do LSASS aciona detecções de acesso a credenciais.

**O primitivo:** `RtlQueryDepthSList` é uma função da `ntdll` que recebe um ponteiro para uma `SLIST_HEADER` e retorna o campo de **profundidade de 16 bits** dessa lista. Fundamentalmente, ela **lê um valor do ponteiro** e o retorna como o **valor de retorno da função** — que se torna o **código de saída da thread** quando a thread termina.

**A técnica:**
1. Crie uma **thread** no processo de destino, definindo seu endereço inicial para `RtlQueryDepthSList`.
2. Passe o **endereço a ser lido** como parâmetro inicial (o argumento da função).
3. Aguarde até que a thread seja encerrada.
4. Chame `GetExitCodeThread` — o **código de saída** contém a **PALAVRA lida** desse endereço.
5. Repita o processo para cada endereço para construir uma primitiva de leitura completa.

**O resultado:** uma leitura **byte a byte** da memória remota **sem uma única chamada `NtReadVirtualMemory`**. O evento observável é a **criação de threads** — que os EDRs também monitoram, mas o padrão é **incomum o suficiente** para burlar regras que buscam especificamente `ReadProcessMemory`.

### 2.2 `WriteProcessMemoryImplementation` — Primitiva de Escrita (Descrição da Thread + APC)

**Substitui:** `NtWriteVirtualMemory` / `WriteProcessMemory`.

**O problema com o padrão:** o ETW-TI captura `NtWriteVirtualMemory` com o PID do alvo, o endereço de destino e a contagem de bytes. A gravação é registrada no momento em que ocorre.

**O primitivo:** utiliza dois mecanismos em combinação:
- **Descrição da thread como canal de dados:** `SetThreadDescription` (`NtSetInformationThread` com `ThreadNameInformation`) permite definir uma **string Unicode** em uma thread. Esse mecanismo pode ser usado para **passar dados** pelo canal de metadados da thread em vez de uma gravação direta na memória.
- **APC para execução:** enfileira uma **APC** (Asynchronous Procedure Call) para uma thread remota. A rotina APC, quando executada, **lê a descrição da thread** e **grava os dados** na região de memória de destino.

**O resultado:** a escrita ocorre por meio do **mecanismo APC** dentro do **próprio contexto de thread** do processo remoto, e não por meio de uma chamada `NtWriteVirtualMemory` externa. A chamada de sistema de escrita direta é **evitada**.

### 2.3 `WriteProcessMemNtQueueApcWrite` — Primitiva de Escrita (Variante APC)

**Substitui:** `NtWriteVirtualMemory` / `WriteProcessMemory`.

**O problema com o padrão:** o mesmo do item anterior.

**O primitivo:** uma abordagem **mais limpa**, que utiliza apenas **chamadas de procedimento remoto (APC)**. `NtQueueApcThread` enfileira uma **chamada de procedimento remoto** em uma thread remota. O **endereço da rotina** e seus **argumentos** são controlados pelo chamador.

**A técnica:**
- Enfileire uma **APC** que aponta para uma **rotina de cópia de memória** (como `RtlCopyMemory` ou um stub que escreve em um endereço fixo).
- Passe os **dados de origem** e o **endereço de destino** como **argumentos da APC**.
- Cada chamada de APC copia um **bloco de dados** para a memória remota.
- **Encadeie várias chamadas APC** para transferir um **buffer de payload inteiro** para o processo alvo.

**O resultado:** a escrita **parece originar-se da própria execução APC do processo alvo** — e não de uma chamada `WriteProcessMemory` externa. O evento observável é `NtQueueApcThread`, que é **incomum** e pode ser monitorado, mas **evita o caminho `NtWriteVirtualMemory`** e sua cobertura ETW-TI.

### 2.4 `VirtualAllocModuleStomping` — Primitiva de Alocação

**Substitui:** `NtAllocateVirtualMemory` / `VirtualAllocEx`.

**O problema com o padrão:** alocar uma nova região `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` é um dos **IOCs de maior relevância** na injeção de processos. Os analisadores de memória o detectam **imediatamente**. Ele não possui arquivo de suporte, nem associação a módulos, sendo um **candidato óbvio** para shellcode.

**O primitivo:** em vez de criar **nova memória**, **sobrescreva a memória existente**.

**A técnica:**
1. Encontre um **módulo já carregado** no processo de destino (normalmente um menos crítico).
2. Altere a proteção da seção de destino usando `VirtualProtectEx` (de `PAGE_EXECUTE_READ` para `PAGE_EXECUTE_READWRITE`).
3. **Escreva o payload** na memória do módulo existente.
4. O payload agora reside em uma **região `MEM_IMAGE`** com um **nome de módulo legítimo** associado.

**O resultado:** os analisadores de memória que procuram regiões `MEM_PRIVATE` RWX **não encontram nada suspeito**. O payload está na mesma memória que `version.dll` (ou outro módulo leve que o processo já carregou legitimamente).

**A desvantagem:** o módulo original fica **corrompido**. Se algo verificar a **integridade do módulo** (comparando bytes na memória com o disco), a modificação será visível.

### 2.5 `CustomLoadLibrary` — Primitiva de Carregamento

**Substitui:** `LdrLoadDll` / `LoadLibrary` / `LoadLibraryA`.

**O problema com o padrão:** `LoadLibrary` aciona o callback **`PsSetLoadImageNotifyRoutine`** do kernel. A DLL está registrada na **`InMemoryOrderModuleList`** do PEB. Todas as ferramentas EDR e de enumeração a detectam.

**O primitivo:** **mapeie manualmente a DLL na memória** sem usar o carregador do Windows.

**Etapas:**
1. Alocar memória para a DLL (usando `VirtualAlloc` ou a primitiva de sobrescrita).
2. Analise os **cabeçalhos PE** da DLL.
3. Copie cada **seção** (`IMAGE_SECTION_HEADER`) para seu **deslocamento de endereço virtual**.
4. Processe a **tabela de importação**: carregue cada dependência, resolva e corrija os ponteiros de função.
5. Aplique **relocações de base** (diferença entre o endereço de carregamento real e `ImageBase`).
6. Ligue **`DllMain`** para `DLL_PROCESS_ATTACH`.

**O resultado:** a DLL está em execução na memória. O **callback de carregamento de imagem nunca foi acionado**. A DLL **não está na lista de módulos**. Projetada para funcionar em conjunto com uma primitiva de escrita (para obter os bytes da DLL no processo de destino) e a primitiva de sobrescrita (para armazenar o mapeamento na memória com suporte de imagem).

**Este conceito é semelhante ao da injeção reflexiva de DLL**, mas implementado como uma **função invocável independente**, em vez de incorporada dentro da DLL.

---

## 💻 3. O Código: Exemplos das Primitivas (Linha por Linha)

Aqui estão exemplos simplificados das primitivas, explicados linha por linha.

### 3.1 `ReadMemoryRtlQueryDepthSList`

```c
// 1. Cria uma thread no processo alvo com o endereço inicial = RtlQueryDepthSList
HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0,
    (LPTHREAD_START_ROUTINE)GetProcAddress(hNtdll, "RtlQueryDepthSList"),
    (LPVOID)targetAddress,  // o endereço a ser lido
    0, NULL);

// 2. Aguarda a thread terminar
WaitForSingleObject(hThread, INFINITE);

// 3. Obtém o código de saída (que contém a palavra lida)
DWORD exitCode = 0;
GetExitCodeThread(hThread, &exitCode);

// 4. O valor lido está em exitCode
printf("Palavra lida: 0x%X\n", exitCode);
```

**O que cada linha faz:**
- `CreateRemoteThread(..., RtlQueryDepthSList, targetAddress, ...)` → cria uma thread que executa `RtlQueryDepthSList` com o argumento `targetAddress`.
- `WaitForSingleObject` → aguarda a thread terminar.
- `GetExitCodeThread` → obtém o **código de saída** da thread (que é o valor lido).
- `printf` → imprime o valor.

### 3.2 `WriteProcessMemNtQueueApcWrite`

```c
// 1. Enfileira uma APC que copia o bloco de dados
NtQueueApcThread(hThread,
    (PKNORMAL_ROUTINE)GetProcAddress(hNtdll, "RtlCopyMemory"),
    (PVOID)targetAddress,     // endereço de destino
    (PVOID)sourceData,        // dados de origem
    (PVOID)blockSize,         // tamanho do bloco
    NULL
);
```

**O que cada linha faz:**
- `NtQueueApcThread(..., RtlCopyMemory, targetAddress, sourceData, blockSize, ...)` → enfileira uma APC que executa `RtlCopyMemory` com os argumentos (destino, origem, tamanho).
- Quando a APC é executada, `RtlCopyMemory` **copia os dados** para a memória remota.

### 3.3 `VirtualAllocModuleStomping`

```c
// 1. Encontra um módulo já carregado (ex: version.dll)
HMODULE hModule = GetModuleHandleA("version.dll");

// 2. Obtém o endereço da seção .text do módulo
PIMAGE_NT_HEADERS ntHeader = ...; // do módulo
PIMAGE_SECTION_HEADER secHeader = ...; // a seção .text
LPVOID textAddr = (LPVOID)((DWORD_PTR)hModule + secHeader->VirtualAddress);

// 3. Torna a seção gravável
DWORD oldProtect;
VirtualProtectEx(hProcess, textAddr, secHeader->SizeOfRawData,
                 PAGE_EXECUTE_READWRITE, &oldProtect);

// 4. Escreve o payload na seção .text do módulo
WriteProcessMemory(hProcess, textAddr, payload, payloadSize, NULL);

// 5. Restaura a proteção
VirtualProtectEx(hProcess, textAddr, secHeader->SizeOfRawData,
                 oldProtect, &oldProtect);
```

**O que cada linha faz:**
- `GetModuleHandleA("version.dll")` → obtém o handle do módulo `version.dll` no processo alvo.
- `textAddr` → o endereço da seção `.text` do módulo.
- `VirtualProtectEx(..., PAGE_EXECUTE_READWRITE, ...)` → torna a seção gravável.
- `WriteProcessMemory(...)` → escreve o payload na seção `.text`.
- `VirtualProtectEx(..., oldProtect, ...)` → restaura a proteção original.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** uma das primitivas (ex: `ReadMemoryRtlQueryDepthSList`).
2. **Rode** o programa com um processo alvo (ex: `notepad.exe`).
3. **Verifique** se o valor lido está correto (compare com o valor real na memória).
4. **Verifique** se **não** houve `NtReadVirtualMemory` (o que é o ponto da primitiva).
5. **Conclusão:** Se o valor foi lido **sem** `NtReadVirtualMemory`, você **entendeu** a primitiva.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **A `RtlQueryDepthSList` retorna o valor errado:** verifique se o endereço `targetAddress` está alinhado e se a função lê corretamente.
- **A APC não é executada:** verifique se a thread alvo está em um estado que permite a entrega da APC (veja a lição 5.8 sobre `NtQueueApcThreadEx2`).
- **O EDR vê:** cada primitiva ainda tem uma **superfície de detecção** — é apenas uma **superfície diferente**. A criação de threads em processos remotos (`ReadMemoryRtlQueryDepthSList`) é monitorada. `NtSetInformationThread` + `NtQueueApcThread` (`WriteProcessMemoryImplementation`) é incomum, mas detectável. `NtQueueApcThread` (`WriteProcessMemNtQueueApcWrite`) é incomum, mas detectável. `VirtualProtectEx` na região do módulo (`VirtualAllocModuleStomping`) é detectado pelo ETW-TI. O **mapeamento manual de PE** (`CustomLoadLibrary`) é detectado por padrões de escrita e realocação de memória.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Injeção em cadeia:** combine as primitivas (ex: `VirtualAllocModuleStomping` + `WriteProcessMemNtQueueApcWrite` + `CustomLoadLibrary`) para construir uma cadeia de injeção que evita as três chamadas de sistema mais monitoradas.
- **ETW-TI:** estude como o ETW do kernel registra as chamadas de sistema de injeção.
- **PE-Sieve / Moneta:** estude como essas ferramentas detectam as primitivas personalizadas.
- **SysWhispers3:** estude a implementação de produção de syscalls indiretas.
