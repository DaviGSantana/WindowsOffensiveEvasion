# 📘 5.5 — Arquivos Fantasma (Ghost Files) — Nível Iniciante

> **Objetivo:** Entender o que é um "arquivo fantasma", como criar um arquivo na memória que é excluído do disco antes mesmo de ser usado, e como o Windows mantém os dados vivos através de um **objeto Section**. Escrito para quem nunca ouviu falar de `FILE_FLAG_DELETE_ON_CLOSE`, de `CreateFileMapping` ou de "arquivo fantasma".

---

## 🧩 1. O Conceito (com suas palavras)

Um **arquivo fantasma** é um arquivo que **existe na memória, mas não no disco**. A técnica cria um arquivo, escreve um conteúdo nele, **mapeia-o para a memória** do processo como um **objeto Section**, e **exclui o arquivo do disco** — tudo isso **antes** que qualquer código do conteúdo seja executado.

**Por que isso é importante?**
Porque os dados da payload **permanecem no espaço de memória do processo** mesmo depois que o arquivo é **removido do sistema de arquivos**. Não há **nada no disco** que um antivírus ou ferramenta forense possa encontrar ao analisar o sistema de arquivos. O arquivo "fantasma" está na memória, mas não no disco.

**Analogia:** Imagine que você escreve uma mensagem em um papel, tira uma **foto** do papel (o objeto Section), e **queima o papel** (a exclusão do arquivo). A foto (a memória) ainda tem a mensagem. Quem procurar o papel no disco não encontra nada. Mas a mensagem ainda está viva na foto.

---

## 🧠 2. A Lógica: Como o Arquivo Fantasma Funciona (Passo a Passo)

### 2.1 Os Conceitos Básicos do Windows

- **`FILE_FLAG_DELETE_ON_CLOSE`:** um flag passado para `CreateFileW`. Quando **todos os handles** do arquivo são fechados, o Windows **exclui o arquivo automaticamente**. Nenhuma chamada `DeleteFile` manual é necessária — o **fechamento** é o gatilho.
- **`FILE_ATTRIBUTE_TEMPORARY`:** indica ao sistema operacional para **manter os dados do arquivo na memória** (cache de páginas) e evitar ao máximo gravá-los em disco. Combina bem com `FILE_FLAG_DELETE_ON_CLOSE`.
- **Objeto Section (arquivo mapeado em memória):** um objeto do kernel que representa um bloco de memória suportado por um arquivo (ou o arquivo de paginação). Criado por `CreateFileMapping`. A seção mantém uma **referência independente** aos dados do arquivo, separada do handle do arquivo.

**A propriedade fundamental:** quando o handle de arquivo é fechado (e o arquivo é excluído do disco), o **objeto Section** mantém os dados **ativos na memória** porque possui sua própria referência às páginas subjacentes. Os dados são liberados somente quando **todos os handles para a Section e todas as views** são fechados.

### 2.2 As Funções Win32

**`CreateFileW` — cria o arquivo:**
```c
HANDLE CreateFileW(
    LPCWSTR lpFileName,
    DWORD   dwDesiredAccess,       // GENERIC_READ | GENERIC_WRITE
    DWORD   dwShareMode,           // 0 (exclusivo)
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD   dwCreationDisposition, // CREATE_ALWAYS
    DWORD   dwFlagsAndAttributes,  // FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE
    HANDLE  hTemplateFile
);
```
**A combinação de `FILE_ATTRIBUTE_TEMPORARY` e `FILE_FLAG_DELETE_ON_CLOSE` é a etapa de configuração fundamental.**

**`CreateFileMapping` — cria o objeto Section:**
```c
HANDLE CreateFileMapping(
    HANDLE hFile,                  // o handle do arquivo (do CreateFileW)
    LPSECURITY_ATTRIBUTES lpFileMappingAttributes,
    DWORD  flProtect,              // PAGE_READONLY
    DWORD  dwMaximumSizeHigh,      // 0 = usa o tamanho do arquivo
    DWORD  dwMaximumSizeLow,       // 0 = usa o tamanho do arquivo
    LPCSTR lpName                  // nullptr (sem nome)
);
```
Cria um objeto Section no kernel com suporte no arquivo. Deve ser chamado **antes** de fechar o handle do arquivo.

**`MapViewOfFile` — mapeia a seção na memória:**
```c
LPVOID MapViewOfFile(
    HANDLE hFileMappingObject,     // o handle da Section
    DWORD  dwDesiredAccess,        // FILE_MAP_READ
    DWORD  dwFileOffsetHigh,
    DWORD  dwFileOffsetLow,
    SIZE_T dwNumberOfBytesToMap    // 0 = toda a seção
);
```
Mapeia a seção para o espaço de endereço virtual do processo atual. Retorna um ponteiro (`baseAddress`) para o primeiro byte da payload.

**`FlushFileBuffers` — força a gravação em cache:**
Chamado depois de `WriteFile` para garantir que os dados sejam confirmados antes da criação da seção sobre eles.

### 2.3 A Ordem de Execução (O Caminho Crítico)

| Etapa | Ligar | O que acontece |
| :--- | :--- | :--- |
| 1 | `CreateFileW` (DELETE_ON_CLOSE) | Arquivo criado no disco, marcado para exclusão automática. |
| 2 | `WriteFile` | Bytes da payload gravados no arquivo. |
| 3 | `FlushFileBuffers` | Garante que os dados sejam gravados em disco/cache. |
| 4 | `GetFileSizeEx` | Registra o tamanho da payload para leitura posterior. |
| 5 | `CreateFileMapping` | O objeto Kernel Section é criado e contém uma referência aos dados. |
| 6 | `MapViewOfFile` | Seção mapeada na memória do processo, `baseAddress` válida. |
| 7 | `CloseHandle(hFile)` | Arquivo excluído do disco — a Section mantém os dados ativos. |
| 8 | Lê via `baseAddress` | O conteúdo pode ser acessado da memória; não existe nenhum arquivo no disco. |
| 9 | `UnmapViewOfFile` + `CloseHandle(hSection)` | Dados liberados da memória. |

**A ordem dos passos 5 → 6 → 7 não é negociável.** Se você fechar o handle do arquivo **antes** de criar o mapeamento, o arquivo será excluído **antes** que a Section possa referenciar os dados.

### 2.4 O Estado Interno Após `CloseHandle(hFile)`

```
Disk:         ghost.bin → DELETED (directory entry removed)
Memory:       baseAddress → [payload bytes] (still valid)
Kernel:       Section object → still open, ref count > 0
Process VAD:  mapped region → backed by Section object
```
A payload está **órfã no sistema de arquivos**, mas **totalmente acessível** dentro do processo.

### 2.5 Equivalentes Win32 vs. NT

| Win32 | NT Native (ntdll.dll) |
| :--- | :--- |
| `CreateFileW` | `NtCreateFile` |
| `CreateFileMapping` | `NtCreateSection` |
| `MapViewOfFile` | `NtMapViewOfSection` |

O uso da camada **NT** reduz a visibilidade dos hooks em nível de API.

---

## 💻 3. O Código: Arquivo Fantasma (Linha por Linha)

Aqui está o código do curso, explicado linha por linha.

```cpp
#include <windows.h>
#include <stdio.h>

int main() {
    // 1. Cria o arquivo com DELETE_ON_CLOSE e TEMPORARY
    HANDLE hFile = CreateFileW(
        L"ghost.bin",
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
        NULL
    );

    // 2. Escreve a payload no arquivo
    const char* payload = "PAYLOAD DATA";
    DWORD written;
    WriteFile(hFile, payload, (DWORD)strlen(payload), &written, NULL);
    FlushFileBuffers(hFile);

    // 3. Obtém o tamanho do arquivo
    LARGE_INTEGER fileSize;
    GetFileSizeEx(hFile, &fileSize);

    // 4. Cria o objeto Section
    HANDLE hSection = CreateFileMapping(
        hFile,
        NULL,
        PAGE_READONLY,
        0, 0,
        NULL
    );

    // 5. Mapeia a seção na memória
    LPVOID baseAddress = MapViewOfFile(
        hSection,
        FILE_MAP_READ,
        0, 0,
        0
    );

    // 6. Fecha o handle do arquivo (o arquivo é excluído do disco)
    CloseHandle(hFile);

    // 7. A payload está acessível via baseAddress (mas não no disco)
    printf("Payload na memoria: %s\n", (char*)baseAddress);

    // 8. Libera a memória
    UnmapViewOfFile(baseAddress);
    CloseHandle(hSection);

    return 0;
}
```

**O que cada linha faz:**
- `CreateFileW(..., FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, ...)` → cria o arquivo no disco, marcado para exclusão automática.
- `WriteFile(...)` → escreve a payload no arquivo.
- `FlushFileBuffers(hFile)` → garante que os dados sejam gravados no cache.
- `GetFileSizeEx(hFile, &fileSize)` → obtém o tamanho do arquivo.
- `CreateFileMapping(hFile, ..., PAGE_READONLY, ...)` → cria o objeto Section.
- `MapViewOfFile(hSection, FILE_MAP_READ, ...)` → mapeia a seção na memória.
- `CloseHandle(hFile)` → fecha o handle do arquivo (o arquivo é excluído do disco, mas a Section mantém os dados).
- `printf("Payload na memoria: %s\n", (char*)baseAddress)` → acessa a payload na memória.
- `UnmapViewOfFile(baseAddress)` → libera a memória.
- `CloseHandle(hSection)` → libera a Section.

---

## 🔬 4. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa. Ele deve imprimir `Payload na memoria: PAYLOAD DATA`.
3. **Verifique o disco:** o arquivo `ghost.bin` **não** deve existir (foi excluído pelo `CloseHandle`).
4. **Verifique a memória:** a payload ainda está acessível via `baseAddress` (o `printf` a imprimiu).
5. **Conclusão:** Se o arquivo não existe no disco, mas a payload está na memória, você **entendeu** o arquivo fantasma.

---

## ⚠️ 5. O Que Pode Dar Errado (e Como Corrigir)

- **O arquivo ainda existe no disco:** verifique se você fechou o handle do arquivo (`CloseHandle(hFile)`).
- **A payload não está na memória:** verifique se o `CreateFileMapping` e o `MapViewOfFile` foram chamados **antes** do `CloseHandle(hFile)`.
- **O EDR vê:** o `FILE_FLAG_DELETE_ON_CLOSE` no `CreateFileW` é visível via ETW/API (ex: Sysmon Event 11). A sequência `CreateFileMapping` → `MapViewOfFile` é um padrão clássico; os EDRs podem sinalizar mapeamentos suspeitos. O objeto Section na tabela de handles do processo é visível no Process Hacker, depurador de kernel, WinObj. Os bytes da payload na memória podem ser encontrados por analisadores de memória (YARA em memória ativa).
- **O que os defensores NÃO conseguem ver:** o arquivo no disco (excluído antes do uso), o caminho do arquivo a ser bloqueado ou colocado em quarentena (não existe nenhum caminho no momento do acesso), e artefatos de análise forense de sistema de arquivos (entrada MFT removida, nenhum conteúdo para escanear).
- **Artefatos forenses que podem sobreviver:** o diário da USN (`$UsnJrnl`) pode registrar a criação e exclusão de arquivos; a pré-busca pode registrar a execução do processo pai; os logs do ETW/Sysmon podem registrar `CreateFile` e eventos de mapeamento; um dump de memória conterá a payload; e o arquivo de paginação (`pagefile.sys`) pode conter os bytes da payload se a memória foi trocada.

---

## 📚 6. Para Ir Além (O Que Estudar Depois)

- **NT Native:** estude como usar `NtCreateFile`, `NtCreateSection` e `NtMapViewOfSection` (camada NT) para reduzir a visibilidade dos hooks.
- **Process Hollowing:** estude como criar um processo suspenso e substituir a imagem (relacionado ao arquivo fantasma).
- **Process Doppelgänging:** estude a técnica que usa transações do NTFS (TxF) para criar um processo a partir de um arquivo "fantasma".
- **PE-Sieve / Moneta:** estude como essas ferramentas detectam payloads na memória.
