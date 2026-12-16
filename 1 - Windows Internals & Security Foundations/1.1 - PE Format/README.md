# 📘 1.1 — PE Format (Portable Executable) — Nível Iniciante

> **Objetivo:** Entender o que é o formato PE, por que ele existe, como o Windows o usa, e como ler um arquivo PE com código C. Sem pressupostos: se você nunca programou em C ou nunca ouviu falar de "PE", este bloco é para você.

---

## 🧩 1. O Que É um PE? (Explicação para quem nunca ouviu falar)

Quando você dá dois cliques em um `.exe` no Windows, o que acontece? O Windows precisa saber:
- Onde está o **código** que deve ser executado.
- Quais **bibliotecas** (DLLs) o programa precisa.
- Onde estão os **dados** (textos, imagens, configurações).
- Qual é o **ponto de entrada** (a primeira instrução que a CPU deve executar).

O **PE (Portable Executable)** é o **formato de arquivo** que responde a essas perguntas. Todo `.exe`, `.dll`, `.sys` (driver) e `.ocx` no Windows segue esse formato.

**Analogia:** Pense no PE como a **capa de um livro**. A capa não é o conteúdo, mas ela diz: o título, o autor, o índice, e onde começa cada capítulo. O PE é a "capa" do executável: ele diz ao Windows onde está o código, os dados, e as bibliotecas.

**Por que isso importa para você?**
Porque, para entender malware e evasão, você precisa entender o **terreno** onde o malware vive. O PE é esse terreno. Se você entende o PE, você entende:
- Onde o malware **esconde** código (em seções, em recursos, em overlays).
- Como ele **importa** APIs (e como pode evitar a IAT para ser furtivo).
- Como ele **altera** permissões de memória (ex: tornar uma seção executável).

---

## 🧱 2. A Estrutura do PE (Passo a Passo)

O PE é uma **sequência de cabeçalhos** (headers) seguida de **seções** (sections). Cada cabeçalho aponta para o próximo. Vamos ver, na ordem:

### 2.1 DOS Header (os primeiros 64 bytes)

Todo PE começa com um **DOS Header**. Ele existe por compatibilidade com o MS-DOS (anos 1980). Os dois campos mais importantes são:

- **`e_magic`** (offset `0x00`, 2 bytes): a assinatura `MZ` (`0x5A4D`). É o "olá, sou um executável".
- **`e_lfanew`** (offset `0x3C`, 4 bytes): um **offset** (posição no arquivo) que aponta para o **NT Header** (o cabeçalho moderno do Windows).

**Por que `e_lfanew` existe?**
Porque o DOS Header tem 64 bytes, mas o NT Header pode começar em qualquer lugar depois disso (geralmente em `0x80` ou `0x100`). O `e_lfanew` diz: "pule para este offset para encontrar o NT Header".

**Exemplo:** Se `e_lfanew = 0x80`, o NT Header começa no byte `0x80` do arquivo.

### 2.2 DOS Stub (opcional)

Depois do DOS Header, pode haver um pequeno programa DOS que exibe "This program cannot be run in DOS mode". Pode ser ignorado.

### 2.3 PE Signature (4 bytes)

No offset indicado por `e_lfanew`, há a assinatura `PE\0\0` (`0x00004550`). É o "olá, sou um PE do Windows".

### 2.4 COFF Header (`IMAGE_FILE_HEADER`, 20 bytes)

Depois da assinatura PE, vem o **COFF Header**. Ele informa:
- **`Machine`** (2 bytes): a arquitetura (`0x014C` = x86, `0x8664` = x64, `0xAA64` = ARM64).
- **`NumberOfSections`** (2 bytes): quantas seções o arquivo tem.
- **`SizeOfOptionalHeader`** (2 bytes): o tamanho do Optional Header (geralmente `0xE0` para x86 ou `0xF0` para x64).
- **`Characteristics`** (2 bytes): flags (ex: `0x0002` = executável, `0x2000` = DLL).

### 2.5 Optional Header (`IMAGE_OPTIONAL_HEADER`)

Apesar do nome "opcional", ele é **essencial** para executáveis. Ele contém:
- **`Magic`** (2 bytes): `0x010B` = PE32 (x86), `0x020B` = PE32+ (x64).
- **`AddressOfEntryPoint`** (4 bytes): o **RVA** (Relative Virtual Address) do ponto de entrada. É um **offset** a partir da ImageBase, não um endereço absoluto.
- **`ImageBase`** (8 bytes no x64, 4 no x86): o endereço preferencial onde a imagem deve ser carregada na memória (ex: `0x400000` para EXEs, `0x10000000` para DLLs).
- **`SectionAlignment`** (4 bytes): alinhamento das seções na memória (geralmente `0x1000`).
- **`FileAlignment`** (4 bytes): alinhamento das seções no arquivo (geralmente `0x200`).
- **`SizeOfImage`** (4 bytes): o tamanho total da imagem quando carregada na memória.
- **`Subsystem`** (2 bytes): `1` = Native, `2` = GUI, `3` = Console.
- **`DllCharacteristics`** (2 bytes): flags de segurança (ASLR, DEP/NX, CFG).
- **`DataDirectory`** (array de 16 entradas de 8 bytes cada): aponta para imports, exports, recursos, relocations, TLS, etc.

### 2.6 Section Headers (`IMAGE_SECTION_HEADER`, 40 bytes cada)

Depois do Optional Header, há um **Section Header** para cada seção. Cada um informa:
- **`Name`** (8 bytes): nome da seção (ex: `.text`, `.data`, `.rdata`).
- **`VirtualSize`** (4 bytes): tamanho da seção na memória.
- **`VirtualAddress`** (4 bytes): o **RVA** da seção na memória.
- **`SizeOfRawData`** (4 bytes): tamanho dos dados da seção no arquivo.
- **`PointerToRawData`** (4 bytes): o **offset** dos dados da seção no arquivo.
- **`Characteristics`** (4 bytes): permissões (ex: `0x60000020` = código + leitura + execução).

### 2.7 Section Data

Depois dos Section Headers, vem o **conteúdo real** de cada seção: o código (`.text`), os dados (`.data`), as strings (`.rdata`), os recursos (`.rsrc`), etc.

---

## 🧠 3. A Lógica: RVA, VA e File Offset (Conceitos Que Confundem)

Três conceitos são fundamentais e confundem muito os iniciantes:

- **File Offset:** a posição (em bytes) dentro do **arquivo em disco**. É o que você vê quando abre o arquivo no HxD.
- **RVA (Relative Virtual Address):** um **offset** a partir da **ImageBase** (o endereço onde a imagem é carregada na memória). É usado dentro do PE (ex: `AddressOfEntryPoint` é um RVA).
- **VA (Virtual Address):** o **endereço absoluto** na memória do processo. É `ImageBase + RVA`.

**Exemplo:**
- `ImageBase = 0x400000`
- `RVA = 0x1000`
- `VA = 0x401000`

**Conversão de RVA para File Offset:**
Se você tem um RVA e quer saber onde ele está no arquivo em disco:
```
File Offset = PointerToRawData + (RVA - VirtualAddress)
```
Onde `PointerToRawData` e `VirtualAddress` são da **seção** que contém o RVA.

**Exemplo:**
- Seção `.text`: `VirtualAddress = 0x1000`, `PointerToRawData = 0x400`.
- RVA procurado: `0x1250`.
- `File Offset = 0x400 + (0x1250 - 0x1000) = 0x650`.

---

## 💻 4. O Código: Parser PE Mínimo (Linha por Linha)

Aqui está um programa em C que lê um arquivo PE e imprime a arquitetura, o Entry Point e as seções. **Não se preocupe se você nunca programou em C**; cada linha está explicada.

```c
#include <windows.h>  // Inclui as definições do Windows (IMAGE_DOS_HEADER, etc.)
#include <stdio.h>    // Inclui printf, malloc, etc.

int main(int argc, char* argv[]) {
    // argc = número de argumentos; argv = array de strings.
    // argv[0] = nome do programa; argv[1] = primeiro argumento (o arquivo).
    if (argc < 2) {
        printf("Uso: %s <arquivo.exe>\n", argv[0]);
        return 1;  // Sai com código de erro.
    }

    // Abre o arquivo em disco.
    // CreateFileA: função do Windows para abrir arquivos.
    // GENERIC_READ = queremos ler; FILE_SHARE_READ = outros podem ler ao mesmo tempo.
    HANDLE hFile = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("Erro ao abrir o arquivo.\n");
        return 1;
    }

    // Obtém o tamanho do arquivo.
    DWORD fileSize = GetFileSize(hFile, NULL);

    // Aloca um buffer na memória para ler o arquivo.
    BYTE* buffer = (BYTE*)malloc(fileSize);

    // Lê o arquivo para o buffer.
    DWORD bytesRead;
    ReadFile(hFile, buffer, fileSize, &bytesRead, NULL);
    CloseHandle(hFile);  // Fecha o arquivo.

    // Interpreta o início do buffer como IMAGE_DOS_HEADER.
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)buffer;

    // Verifica a assinatura MZ.
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        printf("Nao e um PE valido (assinatura MZ ausente).\n");
        free(buffer);
        return 1;
    }

    // Usa e_lfanew (offset no arquivo) para encontrar o NT Header.
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(buffer + dos->e_lfanew);

    // Verifica a assinatura PE.
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        printf("Nao e um PE valido (assinatura PE ausente).\n");
        free(buffer);
        return 1;
    }

    // Lê a arquitetura (Machine).
    WORD machine = nt->FileHeader.Machine;
    printf("Arquitetura: ");
    if (machine == IMAGE_FILE_MACHINE_I386) printf("x86\n");
    else if (machine == IMAGE_FILE_MACHINE_AMD64) printf("x64\n");
    else if (machine == IMAGE_FILE_MACHINE_ARM64) printf("ARM64\n");
    else printf("Desconhecida (0x%04X)\n", machine);

    // Lê o Entry Point (RVA) e a ImageBase.
    DWORD entryPointRVA = nt->OptionalHeader.AddressOfEntryPoint;
    ULONGLONG imageBase = nt->OptionalHeader.ImageBase;
    printf("Entry Point (RVA): 0x%08X\n", entryPointRVA);
    printf("Entry Point (VA):  0x%llX\n", imageBase + entryPointRVA);

    // Lê o número de seções.
    printf("Numero de secoes: %d\n", nt->FileHeader.NumberOfSections);

    // Lista as seções.
    // IMAGE_FIRST_SECTION(nt) retorna um ponteiro para o primeiro Section Header.
    IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
        printf("  Secao %d: %-8s VA=0x%08X Raw=0x%08X Size=0x%08X\n",
            i, section->Name, section->VirtualAddress,
            section->PointerToRawData, section->SizeOfRawData);
    }

    free(buffer);  // Libera a memória.
    return 0;
}
```

**O que cada linha faz (resumo):**
- `CreateFileA` → abre o arquivo em disco.
- `ReadFile` → lê o conteúdo para um buffer na memória.
- `IMAGE_DOS_HEADER* dos` → interpreta o início do buffer como DOS Header.
- `dos->e_magic != IMAGE_DOS_SIGNATURE` → verifica a assinatura `MZ`.
- `buffer + dos->e_lfanew` → calcula o endereço do NT Header (offset no arquivo).
- `nt->Signature != IMAGE_NT_SIGNATURE` → verifica a assinatura `PE\0\0`.
- `nt->FileHeader.Machine` → lê a arquitetura.
- `nt->OptionalHeader.AddressOfEntryPoint` → lê o RVA do Entry Point.
- `nt->OptionalHeader.ImageBase` → lê a ImageBase preferencial.
- `IMAGE_FIRST_SECTION(nt)` → retorna o ponteiro para o primeiro Section Header.
- O loop lista as seções com `Name`, `VirtualAddress`, `PointerToRawData`, `SizeOfRawData`.

---

## 🔬 5. O Teste (o que fazer para provar que entendeu)

1. **Instale um compilador C:**
   - No Windows: **Visual Studio Community** (gratuito) ou **MinGW** (gcc).
   - Se usar MinGW: `gcc parser.c -o parser.exe`.
2. **Compile o código** acima.
3. **Rode** o programa passando um executável conhecido:
   ```
   parser.exe C:\Windows\System32\notepad.exe
   ```
4. **Anote** o resultado:
   - Arquitetura (x64?).
   - Entry Point (RVA e VA).
   - Número de seções.
   - Nomes das seções (`.text`, `.data`, `.rdata`, etc.).
5. **Compare** com o **PE-bear** (ferramenta gratuita):
   - Abra o `notepad.exe` no PE-bear.
   - Verifique se a arquitetura, o Entry Point e as seções batem com o que o seu parser imprimiu.
6. **Conclusão:** Se os valores batem, você **entendeu** o PE. Se não batem, alguma linha do seu código está errada — me mande o erro.

---

## ⚠️ 6. O Que Pode Dar Errado (e Como Corrigir)

- **Erro de compilação:** `IMAGE_NT_HEADERS` não definido → inclua `<windows.h>`, que já inclui `<winnt.h>`.
- **Arquivo não é PE:** O parser deve verificar as assinaturas `MZ` e `PE\0\0` antes de acessar os campos. Se não verificar, pode acessar memória inválida.
- **e_lfanew fora dos limites:** Um arquivo malicioso pode ter um `e_lfanew` que aponta para fora do buffer. Um parser robusto deve validar `e_lfanew < fileSize`.
- **O EDR vê:** A leitura do PE é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware lê o PE e depois faz algo suspeito, ele correlaciona.

---

## 📚 7. Para Ir Além (O Que Estudar Depois)

- **PEB (Process Environment Block):** O PE é o arquivo; o PEB é a estrutura em memória que o Windows cria para o processo. Estude o PEB para entender como o malware encontra APIs sem usar a IAT.
- **IAT (Import Address Table):** Estude como o Windows resolve as importações e como o malware pode **evitar** a IAT (usando `GetProcAddress` ou o PEB).
- **Section Characteristics:** Estude as flags de permissão (`.text` = `0x60000020`, `.data` = `0xC0000040`, etc.) e como o malware pode **alterar** as permissões em memória (ex: `VirtualProtect` para tornar uma seção executável).
- **Relocations:** Estude como o Windows ajusta os endereços quando o ASLR está habilitado.

