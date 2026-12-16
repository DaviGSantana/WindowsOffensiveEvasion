# 📘 4.9 — IAT Hooking (Import Address Table Hooking) — Nível Iniciante

> **Objetivo:** Entender o que é a IAT (Import Address Table), como o Windows resolve as importações, o que é IAT Hooking, como codar um hook de IAT em C++ (patch + função de hook + chamada ao original), e por que essa técnica é usada (e quais são as limitações). Escrito para quem nunca ouviu falar de IAT, de hook ou de resolução de imports.

---

## 🧩 1. O Conceito (com suas palavras)

Quando você compila um programa que chama `MessageBoxA`, o **linker** coloca uma **entrada** na **IAT (Import Address Table)** do executável. A IAT é uma **tabela de ponteiros**: cada entrada aponta para o **endereço real** da função (ex: o endereço de `MessageBoxA` dentro da `user32.dll`). Quando o seu código chama `MessageBoxA`, o compilador gera `CALL [IAT + offset]` — uma **chamada indireta** através da entrada da IAT.

**O que é IAT Hooking?** É **modificar o ponteiro** na IAT para apontar para **outra função** (o seu **hook**). Quando o programa (ou **qualquer outro código no processo**) chamar `MessageBoxA`, a chamada vai para a **sua função**, e não para a original. A sua função pode fazer o que quiser (ex: registrar a chamada, modificar os argumentos) e depois **chamar a função original** (através de um ponteiro salvo).

**Por que isso importa?**
Porque o IAT Hooking é uma técnica **poderosa** de **interceptação**: você pode monitorar ou modificar **todas** as chamadas de uma função específica **dentro do seu processo**. É usado por **depuradores** (para breakpoints), **antivírus** (para monitorar chamadas de API), **sandboxes** (para observar comportamento) e **malware** (para esconder chamadas suspeitas).

**Analogia:** A IAT é como um **catálogo telefônico** que diz "para ligar para o João, disque 1234". O IAT Hooking é como **trocar o número do João no catálogo** para "5678" (o seu número). Quando alguém liga para o João, a ligação vai para você. Você pode atender, gravar a conversa, e depois **repassar** para o João verdadeiro.

---

## 🧠 2. A Lógica: Como o IAT Hooking Funciona (Passo a Passo)

### 2.1 A Estrutura da IAT

A IAT é uma **tabela de ponteiros de função**, uma entrada por função importada. Para cada DLL importada, há um `IMAGE_IMPORT_DESCRIPTOR`, que contém:

| Campo | O que é |
| :--- | :--- |
| `OriginalFirstThunk` | RVA da **INT** (Import Name Table) — a tabela de **nomes** das funções. |
| `FirstThunk` | RVA da **IAT** (Import Address Table) — a tabela de **endereços** das funções. |
| `Name` | RVA do **nome da DLL** (ex: `"user32.dll"`). |

**INT** e **IAT** são **matrizes paralelas**: a entrada `i` da INT (o nome da função) corresponde à entrada `i` da IAT (o endereço da função).

### 2.2 O Fluxo do IAT Hooking

1. **Navegar os cabeçalhos PE** para encontrar o `IMAGE_IMPORT_DESCRIPTOR` (o ponto de entrada da IAT).
2. **Percorrer cada `IMAGE_IMPORT_DESCRIPTOR`** (uma por DLL).
3. **Percorrer cada entrada da INT/IAT** (uma por função).
4. **Comparar o nome** da função (da INT) com o nome procurado (ex: `"MessageBoxA"`).
5. **Se encontrar:**
   - **Salvar** o ponteiro original da IAT (para poder chamar a função original depois).
   - **Chamar `VirtualProtect`** para tornar a página da IAT **gravável** (a IAT é somente leitura após o carregamento).
   - **Sobrescrever** o ponteiro da IAT com o endereço da **função de hook**.
   - **Restaurar** a proteção original.
6. **Na função de hook:** fazer o que quiser e **chamar o original** (através do ponteiro salvo).

### 2.3 O `VirtualProtect`

A seção `.rdata` (onde a IAT geralmente fica) é marcada como **somente leitura** pelo carregador PE após a inicialização. Escrever nela **sem `VirtualProtect`** causa uma **violação de acesso**. Por isso, você chama `VirtualProtect` na página da IAT para torná-la **gravável**, faz o patch, e depois **restaura** a proteção original.

### 2.4 A Limitação: `GetProcAddress` Ignora o Hook

O IAT Hooking **só intercepta** chamadas que **passam pela IAT**. Se um código fizer:

```cpp
auto pMsgBox = (pMBtype)GetProcAddress(GetModuleHandleA("user32.dll"), "MessageBoxA");
pMsgBox(...);
```

Isso resolve o endereço **diretamente da EAT** (Export Address Table) da `user32.dll`. A IAT **não está envolvida**. O hook é **completamente ignorado**.

**Por isso**, o IAT Hooking é **menos poderoso** que o **inline hooking** (que modifica os **primeiros bytes** da função original). O inline hook intercepta **todas** as chamadas, independentemente de como foram resolvidas.

---

## 💻 3. O Código: IAT Hooking (Linha por Linha)

Aqui está o código do curso, explicado linha por linha.

### 3.1 `getImportTable` — Encontra a IAT

```cpp
PIMAGE_IMPORT_DESCRIPTOR getImportTable() {
    // 1. Obtém a base do próprio processo
    DWORD_PTR baseAddress = (DWORD_PTR)GetModuleHandleA(NULL);

    // 2. Navega os cabeçalhos PE
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)baseAddress;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(baseAddress + dosHeader->e_lfanew);

    // 3. Obtém o RVA do Import Directory
    DWORD importRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;

    // 4. Retorna o ponteiro para o primeiro IMAGE_IMPORT_DESCRIPTOR
    return (PIMAGE_IMPORT_DESCRIPTOR)(baseAddress + importRVA);
}
```

**O que cada linha faz:**
- `GetModuleHandleA(NULL)` → obtém a base do próprio executável.
- `dosHeader` → o DOS Header.
- `ntHeaders` → o NT Header.
- `importRVA` → o RVA do Import Directory.
- `return` → o ponteiro para o primeiro `IMAGE_IMPORT_DESCRIPTOR`.

### 3.2 `iatHooking` — Aplica o Hook

```cpp
void iatHooking(const char* funcName, void* hookFunction) {
    DWORD_PTR baseAddress = (DWORD_PTR)GetModuleHandleA(NULL);
    PIMAGE_IMPORT_DESCRIPTOR importTable = getImportTable();

    // 1. Percorre cada DLL importada
    while (importTable->Name) {
        // 2. Obtém a INT e a IAT
        PIMAGE_THUNK_DATA intTable = (PIMAGE_THUNK_DATA)(baseAddress + importTable->OriginalFirstThunk);
        PIMAGE_THUNK_DATA iatTable = (PIMAGE_THUNK_DATA)(baseAddress + importTable->FirstThunk);

        // 3. Percorre cada função importada
        while (intTable->u1.AddressOfData) {
            // 4. Obtém o nome da função
            PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)(baseAddress + intTable->u1.AddressOfData);

            // 5. Compara com o nome procurado
            if (strcmp((const char*)importByName->Name, funcName) == 0) {
                // 6. Salva o ponteiro original
                void* original = (void*)iatTable->u1.Function;

                // 7. Torna a IAT gravável
                DWORD oldProtect;
                VirtualProtect(&iatTable->u1.Function, sizeof(DWORD_PTR), PAGE_READWRITE, &oldProtect);

                // 8. Sobrescreve com o hook
                iatTable->u1.Function = (DWORD_PTR)hookFunction;

                // 9. Restaura a proteção
                VirtualProtect(&iatTable->u1.Function, sizeof(DWORD_PTR), oldProtect, &oldProtect);

                // (O original deve ser salvo em uma variável global para ser usado no hook)
                return;
            }

            // 10. Avança INT e IAT em paralelo
            intTable++;
            iatTable++;
        }

        importTable++;
    }
}
```

**O que cada linha faz:**
- `while (importTable->Name)` → percorre cada DLL importada.
- `intTable` / `iatTable` → os ponteiros para a INT e a IAT da DLL atual.
- `while (intTable->u1.AddressOfData)` → percorre cada função importada.
- `importByName` → o `IMAGE_IMPORT_BY_NAME` (o nome da função).
- `strcmp(importByName->Name, funcName) == 0` → compara o nome.
- `original = (void*)iatTable->u1.Function;` → salva o ponteiro original.
- `VirtualProtect(&iatTable->u1.Function, ...)` → torna a página gravável.
- `iatTable->u1.Function = (DWORD_PTR)hookFunction;` → sobrescreve o ponteiro com o hook.
- `VirtualProtect(..., oldProtect, ...)` → restaura a proteção.
- `intTable++; iatTable++;` → avança as duas tabelas **em paralelo**.

### 3.3 A Função de Hook

```cpp
typedef int (WINAPI* pOriginalMessageBoxA)(HWND, LPCSTR, LPCSTR, UINT);
pOriginalMessageBoxA originalMessageBoxA = NULL;

int WINAPI hookedMessageBox(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType) {
    // Lógica customizada
    printf("MessageBox chamada: %s\n", lpText);

    // Chama o original
    return originalMessageBoxA(hWnd, lpText, lpCaption, uType);
}

int main() {
    // 1. Salva o ponteiro original
    // (Deve ser feito ANTES do patch)
    originalMessageBoxA = (pOriginalMessageBoxA)GetProcAddress(
        GetModuleHandleA("user32.dll"), "MessageBoxA"
    );

    // 2. Aplica o hook
    iatHooking("MessageBoxA", hookedMessageBox);

    // 3. Chama MessageBoxA (vai para o hook)
    MessageBoxA(NULL, "Teste", "Titulo", MB_OK);

    return 0;
}
```

**O que cada linha faz:**
- `originalMessageBoxA = ...` → salva o ponteiro original (antes do patch).
- `iatHooking("MessageBoxA", hookedMessageBox);` → aplica o hook.
- `MessageBoxA(...)` → a chamada passa pelo IAT, que agora aponta para `hookedMessageBox`.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa. Ele deve imprimir `MessageBox chamada: Teste` **antes** de mostrar a caixa de mensagem.
3. **Conclusão:** Se o hook foi chamado, você **entendeu** o IAT Hooking.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O hook não é chamado:** verifique se o nome da função está correto (case-sensitive) e se a IAT foi realmente patchada.
- **`VirtualProtect` falha:** verifique se a página da IAT está correta.
- **A chamada ao original falha:** verifique se `originalMessageBoxA` foi salvo **antes** do patch.
- **O EDR vê:** chamar `VirtualProtect` na região da IAT é **anômalo** para código que não é do carregador. EDRs que interceptam `VirtualProtect` ou `NtProtectVirtualMemory` registram isso. Ferramentas de segurança comparam cada entrada da IAT com a EAT correspondente na DLL de destino; uma **incompatibilidade** revela um patch. Se o endereço da função de hook **não estiver** dentro do intervalo de endereços de nenhum módulo carregado, ele se destaca em uma varredura da IAT. O **ETW do kernel** registra as chamadas `NtProtectVirtualMemory` no intervalo da IAT do processo atual. Além disso, qualquer chamada via `GetProcAddress` **ignora completamente** o hook de IAT.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **Inline Hooking:** estude como modificar os **primeiros bytes** da função original (em vez de modificar a IAT). O inline hook intercepta **todas** as chamadas, independentemente de como foram resolvidas.
- **IAT Hooking em outro processo:** estude como aplicar o IAT Hooking em um **processo remoto** (via `WriteProcessMemory`).
- **EAT Hooking:** estude como modificar a **Export Address Table** da DLL (em vez da IAT do chamador).
- **Detecção de IAT Hooking:** estude como os EDRs detectam a técnica (comparação IAT vs. EAT, `VirtualProtect` na IAT, etc.).
