# 📘 4.5 — Halo's Gate: Recuperação de SSN de Stub Vizinho — Nível Iniciante

> **Objetivo:** Entender o que é o Halo's Gate, por que ele existe (para resolver o problema do Hell's Gate quando o stub está hookado), como funciona a busca por stubs vizinhos, e como codar o `GetSSN()` com a busca por vizinhos. Escrito para quem nunca ouviu falar de Halo's Gate, de SSN ou de stubs.

---

## 🧩 1. O Conceito (com suas palavras)

No módulo 4.4, você viu o **Hell's Gate**: ele recupera o **SSN** (System Service Number) lendo o **stub** da função `Nt*` na `ntdll.dll`. O SSN é o número que o kernel usa para indexar a SSDT e chamar a função correta.

**O problema do Hell's Gate:** se o EDR **hookou** o stub (substituiu os primeiros bytes por um `JMP`), o padrão `4C 8B D1 B8` **não existe mais**, e o Hell's Gate **falha** em recuperar o SSN.

**A solução do Halo's Gate:** os stubs da `ntdll` são **contíguos** na memória (um após o outro) e os SSNs são **sequenciais**. Se o stub alvo está hookado, o Halo's Gate **procura um stub vizinho** (o anterior ou o próximo) que esteja **limpo** (não hookado), lê o SSN desse vizinho, e **calcula** o SSN do alvo (somando ou subtraindo a distância).

**Por que isso importa?**
Porque o Halo's Gate **contorna** o hook do EDR: mesmo que o stub alvo esteja hookado, você **ainda consegue** o SSN correto, e pode executar a syscall diretamente.

**Analogia:** Imagine que você precisa do número do prato de um restaurante, mas o cardápio daquele prato está **coberto** (hookado). O Halo's Gate é como **olhar o cardápio do prato ao lado** (o vizinho): se o prato ao lado tem o número 42, e você sabe que os pratos são **sequenciais**, o prato que você quer tem o número 43 (se for o próximo) ou 41 (se for o anterior).

---

## 🧠 2. A Lógica: Como o Halo's Gate Funciona (Passo a Passo)

### 2.1 Os Stubs São Contíguos

Na `ntdll.dll`, os stubs das funções `Nt*` são **adjacentes** na seção `.text`. Cada stub tem **aproximadamente 32 bytes** (o tamanho exato pode variar, mas é estável na prática).

**A fórmula do Halo's Gate:**
```
next_stub = target_stub + 32
prev_stub = target_stub - 32
```

### 2.2 Os SSNs São Sequenciais

A Microsoft compila a `ntdll` com as funções `Nt*` **ordenadas por SSN**. Isso significa que, se `NtOpenProcess` tem SSN `N`, o stub **imediatamente seguinte** tem SSN `N+1`, e o **imediatamente anterior** tem SSN `N-1`.

### 2.3 O Algoritmo do Halo's Gate

O Halo's Gate estende o `GetVxTableEntry()` do Hell's Gate com um **loop**:

1. **Encontrar o endereço do stub alvo** (via EAT walk, idêntico ao Hell's Gate).
2. **Verificar se o stub está limpo** (padrão `4C 8B D1 B8`).
3. **Se limpo → ler o SSN diretamente** (comportamento do Hell's Gate).
4. **Se hookado (E9 ou similar) → entrar na busca por vizinhos:**
   - Para `i = 1, 2, 3, ...`:
     - Verificar `stub + i*32`: se limpo, `SSN = neighbor_SSN - i`.
     - Verificar `stub - i*32`: se limpo, `SSN = neighbor_SSN + i`.
     - Se encontrou → armazenar o SSN, sair do loop.
   - Se não encontrou nenhum vizinho limpo após N iterações → falhar.

**O contador `i`** rastreia a **distância** entre o vizinho limpo e o alvo. Subtraindo `i` do SSN de um vizinho **à frente** (ou adicionando `i` ao SSN de um vizinho **atrás**), obtemos o SSN do alvo.

### 2.4 As Limitações do Halo's Gate

| Suposição | Risco se quebrada |
| :--- | :--- |
| Os stubs são contíguos em intervalos de 32 bytes. | Se a Microsoft alterar o tamanho do stub, o cálculo do deslocamento do vizinho falhará. |
| Os SSNs são sequenciais por posição de memória. | Se houver alterações na ordem, o cálculo de `+/- i` resulta em um SSN incorreto. |
| Pelo menos um vizinho é limpo. | Se **todos** os vizinhos no alcance de busca também estiverem hookados, o Halo's Gate falha. |

**A terceira limitação** — todos os vizinhos hookados — é exatamente o problema que o **Tartarus' Gate** resolve.

---

## 💻 3. O Código: Halo's Gate (Linha por Linha)

Aqui está a função `GetSSN()` do curso, explicada linha por linha.

```cpp
BOOL GetSSN(PVOID pModuleBase, PIMAGE_EXPORT_DIRECTORY pImageExportDirectory, PVX_TABLE_ENTRY pVxTableEntry) {
    PDWORD pdwAddressOfFunctions = (PDWORD)((DWORD_PTR)pModuleBase + pImageExportDirectory->AddressOfFunctions);
    PDWORD pdwAddressOfNames = (PDWORD)((DWORD_PTR)pModuleBase + pImageExportDirectory->AddressOfNames);
    PWORD pwAddressOfNameOrdinals = (PWORD)((DWORD_PTR)pModuleBase + pImageExportDirectory->AddressOfNameOrdinals);

    for (DWORD dwIdx = 0; dwIdx < pImageExportDirectory->NumberOfNames; dwIdx++) {
        char* pszFunctionName = (char*)((DWORD_PTR)pModuleBase + pdwAddressOfNames[dwIdx]);

        if (djb2(pszFunctionName) == pVxTableEntry->dwHash) {
            DWORD_PTR dwFunctionRVA = pdwAddressOfFunctions[pwAddressOfNameOrdinals[dwIdx]];
            pVxTableEntry->pAddress = (PVOID)((DWORD_PTR)pModuleBase + dwFunctionRVA);

            BYTE* pStub = (BYTE*)pVxTableEntry->pAddress;

            // 1. Verifica se o stub está limpo
            if (pStub[0] == 0x4C && pStub[3] == 0xB8) {
                pVxTableEntry->wSystemCall = *(WORD*)(pStub + 4);
                return TRUE;
            }

            // 2. Stub hookado: busca por vizinhos
            for (DWORD i = 1; i < 100; i++) {
                // 2a. Vizinho à frente
                BYTE* pNext = pStub + i * 32;
                if (pNext[0] == 0x4C && pNext[3] == 0xB8) {
                    pVxTableEntry->wSystemCall = (*(WORD*)(pNext + 4)) - i;
                    return TRUE;
                }

                // 2b. Vizinho atrás
                BYTE* pPrev = pStub - i * 32;
                if (pPrev[0] == 0x4C && pPrev[3] == 0xB8) {
                    pVxTableEntry->wSystemCall = (*(WORD*)(pPrev + 4)) + i;
                    return TRUE;
                }
            }

            return FALSE; // Nenhum vizinho limpo encontrado
        }
    }
    return FALSE;
}
```

**O que cada linha faz:**
- `pdwAddressOfFunctions`, `pdwAddressOfNames`, `pwAddressOfNameOrdinals` → as três tabelas do EAT.
- `for (DWORD dwIdx = 0; dwIdx < ...->NumberOfNames; dwIdx++)` → percorre cada nome de função exportada.
- `char* pszFunctionName = ...` → obtém o nome da função.
- `if (djb2(pszFunctionName) == pVxTableEntry->dwHash)` → compara o hash do nome com o hash procurado.
- `dwFunctionRVA = ...` → obtém o RVA da função.
- `pVxTableEntry->pAddress = ...` → obtém o endereço virtual do stub.
- `BYTE* pStub = (BYTE*)pVxTableEntry->pAddress;` → ponteiro para o stub.
- `if (pStub[0] == 0x4C && pStub[3] == 0xB8)` → verifica se o stub está **limpo**.
- `pVxTableEntry->wSystemCall = *(WORD*)(pStub + 4);` → lê o SSN diretamente.
- `return TRUE;` → sucesso.
- **Se o stub está hookado:** o loop `for (DWORD i = 1; i < 100; i++)` procura vizinhos.
- `BYTE* pNext = pStub + i * 32;` → vizinho à frente.
- `if (pNext[0] == 0x4C && pNext[3] == 0xB8)` → verifica se o vizinho está limpo.
- `pVxTableEntry->wSystemCall = (*(WORD*)(pNext + 4)) - i;` → SSN do vizinho **menos** `i`.
- `BYTE* pPrev = pStub - i * 32;` → vizinho atrás.
- `pVxTableEntry->wSystemCall = (*(WORD*)(pPrev + 4)) + i;` → SSN do vizinho **mais** `i`.
- `return FALSE;` → nenhum vizinho limpo encontrado.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código do curso (x64, Visual Studio, com o assembly x64).
2. **Rode** o programa **com o EDR ativo** (que hooka a `ntdll`). O Halo's Gate deve recuperar o SSN do vizinho.
3. **Compare** o SSN recuperado com o valor esperado (via x64dbg).
4. **Conclusão:** Se o SSN recuperado bate com o valor esperado, mesmo com o stub hookado, você **entendeu** o Halo's Gate.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **Nenhum vizinho limpo encontrado:** o EDR pode ter hookado **todos** os stubs no alcance de busca. Nesse caso, o Halo's Gate falha. **Solução:** use o **Tartarus' Gate** (que faz o mesmo, mas para `ntdll` e `win32u.dll`).
- **O SSN recuperado está errado:** verifique se o **tamanho do stub** (32 bytes) está correto para a sua versão do Windows. O tamanho pode variar.
- **O EDR vê:** as **leituras de memória multi-stub** (target+32, target+64, etc.) são um **padrão de varredura reconhecível**. Além disso, todos os sinais do Hell's Gate se aplicam: análise do EAT, endereço de retorno de syscall fora da `ntdll`, análise comportamental das syscalls. Se o alcance da busca for grande (muitos stubs hookados), o próprio loop de varredura se torna uma anomalia comportamental detectável.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Tartarus' Gate:** estude a variante que faz o mesmo para `ntdll` e `win32u.dll`, e que lida com stubs hookados de forma mais robusta.
- **SysWhispers3:** estude a implementação de produção (gera o código assembly automaticamente).
- **Indirect Syscalls:** estude como executar a `syscall` a partir do seu próprio código, mas com o **endereço de retorno** dentro da `ntdll` (para preservar a pilha de chamadas).
- **Detecção de Halo's Gate:** estude como os EDRs detectam a varredura por vizinhos (leituras de memória em endereços contíguos).
