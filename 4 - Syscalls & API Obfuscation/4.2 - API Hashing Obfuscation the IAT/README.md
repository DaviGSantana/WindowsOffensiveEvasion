# 📘 4.2 — Hashing de API para Evasão de Defesa — Nível Iniciante

> **Objetivo:** Entender o que é API Hashing, por que ele esconde os nomes das APIs da análise estática, como funciona o algoritmo de hash, e como codar a resolução de APIs por hash em C++. Escrito para quem nunca ouviu falar de IAT, hash ou export directory.

---

## 🧩 1. O Conceito (com suas palavras)

Quando um programa em C++ chama uma API do Windows (ex: `CreateThread`), o **linker** coloca o **nome** da API na **IAT (Import Address Table)** do executável. Se um antivírus (ou uma ferramenta como `strings`) olhar a IAT, ele vê `CreateThread` e **desconfia**: "isso é um programa que cria threads".

A **API Hashing** é uma técnica para **esconder** os nomes das APIs. Em vez de guardar a string `"CreateThread"` no executável, você guarda um **valor numérico** (um **hash**) calculado a partir do nome. O hash não revela o nome (é um número), então a análise estática **não vê** `CreateThread`.

**Como o programa encontra a API, então?** Em runtime, o programa **percorre** a lista de funções exportadas pela `kernel32.dll` (ou `ntdll.dll`), **calcula o hash** de cada nome de função, e **compara** com o hash embutido no código. Quando encontra uma correspondência, ele obtém o **endereço** da função e a chama.

**Por que isso importa?**
Porque a IAT é uma **superfície de detecção** muito usada por antivírus e ferramentas de análise. Se você esconde os nomes das APIs, a análise estática **não sabe** o que o programa faz. A API Hashing **não** engana a análise dinâmica (hooks em runtime), mas **dificulta** muito a análise estática.

**Analogia:** Imagine que você quer pedir uma pizza, mas não quer que ninguém ouça o nome "pizza". Em vez de dizer "pizza", você diz um **código** (ex: "prato 123"). A cozinha (o Windows) sabe que o código 123 é "pizza", e prepara. Quem ouve não sabe o que você pediu. A API Hashing é isso: você guarda o **código** (hash) em vez do **nome** (string).

---

## 🧠 2. A Lógica: Como a API Hashing Funciona (Passo a Passo)

O processo tem **duas etapas**: (1) calcular o hash das APIs em **tempo de compilação** (offline, antes de compilar), e (2) resolver a API em **tempo de execução** (em runtime).

### 2.1 Etapa 1 — Geração do Hash (Offline, em PowerShell)

Antes de compilar, você calcula o hash de cada API que vai usar. O script PowerShell usa um algoritmo customizado com uma **semente** (`0x35`) e um **número mágico** (`0xab10f29f`):

```powershell
function Get-ApiHash {
    param([string[]]$InputList)
    $limit = [bigint]4294967296
    foreach ($api in $InputList) {
        [bigint]$hash = 0x35
        [bigint]$magic = 0xab10f29f
        foreach ($char in $api.ToCharArray()) {
            [bigint]$c = [int]$char
            $hash = (($hash * $magic) + $c) % $limit
        }
        $hashHex = "0x$(([Int64]$hash).ToString('x8'))"
        Write-Host "$api`t $hashHex"
    }
}
```

**O que cada linha faz:**
- `$hash = 0x35` → a semente do hash.
- `$magic = 0xab10f29f` → o número mágico (multiplicador).
- `foreach ($char in $api.ToCharArray())` → percorre cada caractere do nome da API.
- `$c = [int]$char` → o valor ASCII do caractere.
- `$hash = (($hash * $magic) + $c) % $limit` → a fórmula do hash: multiplica o hash pelo magic, soma o caractere, e faz o módulo (para caber em 32 bits).
- `$hashHex = "0x$(([Int64]$hash).ToString('x8'))"` → converte o hash para hexadecimal.

**Exemplo de saída:**
```
CreateThread    0x00544e304
NtOpenProcess   0x...
```

### 2.2 Etapa 2 — Resolução da API em Runtime (C++)

O código C++ **replica o mesmo algoritmo de hash**. Ele percorre os **cabeçalhos PE** da DLL (`kernel32.dll`), encontra o **diretório de exportação** (Export Directory), e calcula o hash de cada nome de função exportada até encontrar o hash correspondente.

**O que é o Export Directory?** É uma estrutura no PE que lista as funções que a DLL **exporta** (oferece para outros programas). A `kernel32.dll` exporta `CreateThread`, `OpenProcess`, `VirtualAlloc`, etc.

---

## 💻 3. O Código: API Hashing (Linha por Linha)

Aqui está o código do curso, explicado linha por linha.

### 3.1 A Função `getHashFromString` — Calcula o Hash

```cpp
DWORD getHashFromString(char* string){
    size_t stringLength = strnlen_s(string, 50);
    DWORD hash = 0x35;
    for (size_t i = 0; i < stringLength; i++)
    {
        hash += (hash * 0xab10f29f + string[i]) & 0xffffff;
    }
    return hash;
}
```

**O que cada linha faz:**
- `strnlen_s(string, 50)` → o tamanho da string (até 50 caracteres).
- `DWORD hash = 0x35;` → a semente do hash.
- `for (size_t i = 0; i < stringLength; i++)` → percorre cada caractere.
- `hash += (hash * 0xab10f29f + string[i]) & 0xffffff;` → a fórmula: multiplica o hash pelo magic, soma o caractere, e aplica a máscara de 24 bits (`& 0xffffff`).
- `return hash;` → retorna o hash.

**Atenção:** o algoritmo em C++ **não é exatamente igual** ao do PowerShell (o PowerShell usa `% $limit`, o C++ usa `& 0xffffff`). O do C++ é uma **simplificação** (trunca para 24 bits). Ambos geram hashes para os mesmos nomes, mas os valores **podem ser diferentes**. Use o **mesmo algoritmo** para calcular o hash e para resolvê-lo.

### 3.2 A Função `getFunctionAddressByHash` — Resolve a API

```cpp
PDWORD getFunctionAddressByHash(char* library, DWORD hash){
    PDWORD functionAddress = (PDWORD)0;
    HMODULE libraryBase = LoadLibraryA(library);

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)libraryBase;
    PIMAGE_NT_HEADERS imageNTHeaders = (PIMAGE_NT_HEADERS)((DWORD_PTR)libraryBase + dosHeader->e_lfanew);

    DWORD_PTR exportDirectoryRVA = imageNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    PIMAGE_EXPORT_DIRECTORY imageExportDirectory = (PIMAGE_EXPORT_DIRECTORY)((DWORD_PTR)libraryBase + exportDirectoryRVA);

    PDWORD addresOfFunctionsRVA = (PDWORD)((DWORD_PTR)libraryBase + imageExportDirectory->AddressOfFunctions);
    PDWORD addressOfNamesRVA = (PDWORD)((DWORD_PTR)libraryBase + imageExportDirectory->AddressOfNames);
    PWORD addressOfNameOrdinalsRVA = (PWORD)((DWORD_PTR)libraryBase + imageExportDirectory->AddressOfNameOrdinals);

    for (DWORD i = 0; i < imageExportDirectory->NumberOfFunctions; i++){
        DWORD functionNameRVA = addressOfNamesRVA[i];
        DWORD_PTR functionNameVA = (DWORD_PTR)libraryBase + functionNameRVA;
        char* functionName = (char*)functionNameVA;
        DWORD_PTR functionAddressRVA = 0;

        DWORD functionNameHash = getHashFromString(functionName);
        
        if (functionNameHash == hash){
            functionAddressRVA = addresOfFunctionsRVA[addressOfNameOrdinalsRVA[i]];
            functionAddress = (PDWORD)((DWORD_PTR)libraryBase + functionAddressRVA);
            printf("%s : 0x%x : %p\n", functionName, functionNameHash, functionAddress);
            return functionAddress;
        }
    }
    return NULL;
}
```

**O que cada linha faz:**
- `HMODULE libraryBase = LoadLibraryA(library);` → carrega a DLL (`kernel32.dll`) na memória.
- `PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)libraryBase;` → obtém o DOS Header.
- `PIMAGE_NT_HEADERS imageNTHeaders = (PIMAGE_NT_HEADERS)((DWORD_PTR)libraryBase + dosHeader->e_lfanew);` → obtém o NT Header.
- `DWORD_PTR exportDirectoryRVA = imageNTHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;` → obtém o **RVA** do Export Directory.
- `PIMAGE_EXPORT_DIRECTORY imageExportDirectory = (PIMAGE_EXPORT_DIRECTORY)((DWORD_PTR)libraryBase + exportDirectoryRVA);` → obtém o ponteiro para o Export Directory.
- `PDWORD addresOfFunctionsRVA = ...;` → a tabela de **endereços das funções**.
- `PDWORD addressOfNamesRVA = ...;` → a tabela de **nomes das funções**.
- `PWORD addressOfNameOrdinalsRVA = ...;` → a tabela de **ordinais** (que liga o nome ao endereço).
- `for (DWORD i = 0; i < imageExportDirectory->NumberOfFunctions; i++)` → percorre cada função exportada.
- `DWORD functionNameRVA = addressOfNamesRVA[i];` → obtém o RVA do nome da função.
- `char* functionName = (char*)functionNameVA;` → obtém o nome da função como string.
- `DWORD functionNameHash = getHashFromString(functionName);` → calcula o hash do nome.
- `if (functionNameHash == hash)` → compara com o hash procurado.
- `functionAddressRVA = addresOfFunctionsRVA[addressOfNameOrdinalsRVA[i]];` → obtém o RVA do endereço da função.
- `functionAddress = (PDWORD)((DWORD_PTR)libraryBase + functionAddressRVA);` → obtém o endereço **virtual** da função (VA).
- `printf(...)` → imprime o nome, o hash e o endereço.
- `return functionAddress;` → retorna o endereço.

### 3.3 A `main` — Chama a API por Hash

```cpp
using customCreateThread = HANDLE(NTAPI*)(
    LPSECURITY_ATTRIBUTES   lpThreadAttributes,
    SIZE_T                  dwStackSize,
    LPTHREAD_START_ROUTINE  lpStartAddress,
    __drv_aliasesMem LPVOID lpParameter,
    DWORD                   dwCreationFlags,
    LPDWORD                 lpThreadId
);

int main()
{
    // Resolve CreateThread address by its hash: 0x00544e304
    PDWORD functionAddress = getFunctionAddressByHash((char*)"kernel32", 0x00544e304);

    // Cast the pointer
    customCreateThread CreateThread = (customCreateThread)functionAddress;
    DWORD tid = 0;

    // Call the function
    HANDLE th = CreateThread(NULL, NULL, NULL, NULL, NULL, &tid);

    return 1;
}
```

**O que cada linha faz:**
- `using customCreateThread = ...` → define o **tipo** da função `CreateThread` (o `typedef`).
- `getFunctionAddressByHash((char*)"kernel32", 0x00544e304);` → resolve a `CreateThread` pelo hash `0x00544e304`.
- `customCreateThread CreateThread = (customCreateThread)functionAddress;` → **cast** do ponteiro para o tipo da função.
- `HANDLE th = CreateThread(NULL, NULL, NULL, NULL, NULL, &tid);` → chama a função.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa. Ele deve imprimir o nome da função (`CreateThread`), o hash, e o endereço.
3. **Abra o `.exe` no PE-bear** e veja a IAT. A `CreateThread` **não** deve aparecer na IAT (porque foi resolvida via hash, não importada estaticamente).
4. **Conclusão:** Se a `CreateThread` não está na IAT, mas o programa a resolveu em runtime, você **entendeu** a API Hashing.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O hash não bate:** verifique se você usou o **mesmo algoritmo** (e a **mesma semente** e **magic**) para calcular o hash e para resolvê-lo. O PowerShell e o C++ usam algoritmos **ligeiramente diferentes** (o C++ trunca para 24 bits). Use o mesmo.
- **O nome da função não está na lista:** verifique se a função é **exportada** pela DLL. A `kernel32.dll` exporta `CreateThread`, mas não exporta funções internas.
- **O EDR vê:** a API Hashing **esconde** os nomes das APIs da **análise estática**, mas **não** engana a **análise dinâmica** (hooks em runtime). O EDR ainda pode ver a chamada à API se o stub estiver hookado. A resolução de APIs via `GetProcAddress` (ou via hash) é um **indicador comportamental**: EDRs que interceptam `GetProcAddress` ou `LdrGetProcedureAddress` podem observar a resolução.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **PE Export Directory:** estude a estrutura `IMAGE_EXPORT_DIRECTORY` (as tabelas `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals`).
- **API Hashing com `ntdll`:** estude como resolver APIs nativas (`NtOpenProcess`) por hash.
- **Syscalls diretos:** estude como executar a instrução `syscall` diretamente (sem `ntdll`), que é o próximo nível de evasão.
- **Unhooking ntdll:** estude como "desvincular" a `ntdll` para remover os hooks do EDR.

