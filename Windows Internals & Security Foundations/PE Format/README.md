# PE Format --- Portable Executable

## Guia de estudo: estrutura, carregamento e análise de executáveis Windows

> **Objetivo:** compreender como um arquivo PE (`.exe`, `.dll`, `.sys`,
> `.ocx`) é organizado, como o Windows interpreta seus cabeçalhos,
> seções e diretórios de dados, e como localizar informações importantes
> durante análise estática e engenharia reversa.

------------------------------------------------------------------------

## 1. Visão geral do formato PE

O **Portable Executable (PE)** é o formato usado por executáveis e
bibliotecas do Windows. Ele descreve a organização dos dados no arquivo
em disco e fornece ao carregador do Windows (*Windows Loader*) as
informações necessárias para mapear a imagem na memória, resolver
dependências e iniciar sua execução.

Exemplos de arquivos PE:

-   `.exe` --- executáveis;
-   `.dll` --- bibliotecas dinâmicas;
-   `.sys` --- drivers;
-   `.ocx` --- componentes baseados em DLL.

O formato também é importante em análise de malware, engenharia reversa
e desenvolvimento de ferramentas que inspecionam executáveis.

### 1.1 Organização geral no arquivo

A estrutura simplificada apresentada no material é:

``` text
[DOS Header]
[DOS Stub]
[PE Signature]
[COFF / File Header]
[Optional Header]
[Section Headers]
[Section Data...]
```

Cada parte tem uma função:

  -----------------------------------------------------------------------
  Parte                               Função
  ----------------------------------- -----------------------------------
  DOS Header                          Identifica o formato e aponta para
                                      os cabeçalhos PE

  DOS Stub                            Pequeno programa legado;
                                      normalmente exibe uma mensagem de
                                      incompatibilidade com DOS

  PE Signature                        Assinatura que identifica o início
                                      dos cabeçalhos NT

  COFF / File Header                  Informa arquitetura, quantidade de
                                      seções e características do arquivo

  Optional Header                     Contém informações essenciais para
                                      o carregamento, como Entry Point,
                                      Image Base e diretórios

  Section Headers                     Descrevem as seções e suas posições
                                      no arquivo e na memória

  Section Data                        Contém código, dados, recursos e
                                      outras informações
  -----------------------------------------------------------------------

**Ideia central:** o PE não é apenas o código do programa. É também um
conjunto de metadados que explica ao Windows como organizar esse código
e seus dados.

------------------------------------------------------------------------

## 2. `IMAGE_DOS_HEADER`

O `IMAGE_DOS_HEADER` é o primeiro cabeçalho de um arquivo PE e possui 64
bytes. A maior parte de seus campos existe por compatibilidade histórica
com o DOS. Para localizar os cabeçalhos PE modernos, dois campos são
especialmente importantes.

  ------------------------------------------------------------------------
  Offset           Campo                          Tamanho Significado
  ---------------- ---------------- --------------------- ----------------
  `+0x00`          `e_magic`               WORD (2 bytes) Assinatura `MZ`,
                                                          valor `0x5A4D`

  `+0x3C`          `e_lfanew`             DWORD (4 bytes) Offset, dentro
                                                          do arquivo, onde
                                                          começam os
                                                          cabeçalhos NT
  ------------------------------------------------------------------------

### 2.1 Assinatura `MZ`

Os dois primeiros bytes do arquivo normalmente representam a assinatura
`MZ`.

-   Valor: `0x5A4D`;
-   Nome do campo: `e_magic`;
-   Uso: verificar se o início do arquivo contém a assinatura DOS
    esperada.

### 2.2 Campo `e_lfanew`

O campo `e_lfanew` indica onde encontrar a assinatura `PE\0\0` e os
cabeçalhos NT.

É importante entender que `e_lfanew` é um **offset no arquivo**, quando
estamos analisando o arquivo em disco. Se o arquivo já estiver mapeado
na memória, a forma de interpretar os endereços depende de como esse
mapeamento foi feito.

### 2.3 DOS Stub

Entre o cabeçalho DOS e os cabeçalhos NT pode existir o **DOS Stub**. O
exemplo clássico exibe a mensagem:

``` text
This program cannot be run in DOS mode.
```

O stub é um resquício de compatibilidade com o ambiente DOS; não
representa o ponto de entrada normal de um programa Windows moderno.

### 2.4 Exemplo de navegação pelos cabeçalhos

Exemplo didático em C, supondo que `base` aponte para o início de uma
imagem PE válida e que os limites da memória já tenham sido verificados:

``` c
IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;

// Verifica a assinatura MZ.
if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
    // Não parece ser um arquivo PE válido.
}

// Localiza os cabeçalhos NT usando e_lfanew.
IMAGE_NT_HEADERS* nt =
    (IMAGE_NT_HEADERS*)((BYTE*)base + dos->e_lfanew);

// Verifica a assinatura PE.
if (nt->Signature != IMAGE_NT_SIGNATURE) {
    // Assinatura NT inválida.
}
```

**Atenção:** esse trecho ilustra a navegação. Um parser robusto também
precisa validar o tamanho do buffer, o valor de `e_lfanew` e se toda
estrutura acessada está dentro dos limites disponíveis.

------------------------------------------------------------------------

## 3. `IMAGE_NT_HEADERS`

Os cabeçalhos NT ficam no offset indicado por `e_lfanew`. A estrutura
reúne três componentes:

``` c
typedef struct _IMAGE_NT_HEADERS64 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;
```

  -----------------------------------------------------------------------
  Componente                          Responsabilidade
  ----------------------------------- -----------------------------------
  `Signature`                         Assinatura `PE\0\0`

  `FileHeader`                        Informações gerais do arquivo e da
                                      arquitetura

  `OptionalHeader`                    Informações necessárias para o
                                      carregamento da imagem
  -----------------------------------------------------------------------

A assinatura PE é representada pelo valor `0x00004550`, correspondente
aos bytes `PE\0\0` na ordem armazenada no arquivo.

------------------------------------------------------------------------

## 4. `IMAGE_FILE_HEADER` --- COFF Header

O `IMAGE_FILE_HEADER` possui 20 bytes. Ele informa características
gerais do arquivo, incluindo a arquitetura e a quantidade de seções.

  ---------------------------------------------------------------------------------
  Offset           Campo                                  Tamanho Descrição
  ---------------- ------------------------ --------------------- -----------------
  `+0x00`          `Machine`                                 WORD Arquitetura de
                                                                  destino

  `+0x02`          `NumberOfSections`                        WORD Quantidade de
                                                                  cabeçalhos de
                                                                  seção

  `+0x04`          `TimeDateStamp`                          DWORD Timestamp
                                                                  registrado no
                                                                  cabeçalho

  `+0x08`          `PointerToSymbolTable`                   DWORD Ponteiro para
                                                                  tabela de
                                                                  símbolos COFF

  `+0x0C`          `NumberOfSymbols`                        DWORD Quantidade de
                                                                  símbolos COFF

  `+0x10`          `SizeOfOptionalHeader`                    WORD Tamanho do
                                                                  Optional Header

  `+0x12`          `Characteristics`                         WORD Flags que
                                                                  descrevem
                                                                  características
                                                                  do arquivo
  ---------------------------------------------------------------------------------

### 4.1 Campo `Machine`

Valores apresentados no material:

  Valor      Arquitetura
  ---------- -------------
  `0x014C`   x86
  `0x8664`   AMD64 / x64
  `0xAA64`   ARM64

Esse campo ajuda a identificar para qual arquitetura o binário foi
produzido.

### 4.2 Campo `NumberOfSections`

Indica quantos `IMAGE_SECTION_HEADER` existem. Cada um descreve uma
seção, como `.text`, `.data` ou `.rdata`.

### 4.3 Campo `SizeOfOptionalHeader`

O material apresenta os tamanhos mais comuns:

  Formato         Tamanho
  ------------- ---------
  PE32 (x86)       `0xE0`
  PE32+ (x64)      `0xF0`

Esses valores são comuns, mas um parser deve usar o tamanho informado no
próprio cabeçalho, em vez de presumir que todo arquivo terá exatamente
esses valores.

### 4.4 Flags de `Characteristics`

  Valor      Flag                            Significado
  ---------- ------------------------------- ---------------------------
  `0x0002`   `IMAGE_FILE_EXECUTABLE_IMAGE`   Imagem executável
  `0x0100`   `IMAGE_FILE_32BIT_MACHINE`      Indica máquina de 32 bits
  `0x2000`   `IMAGE_FILE_DLL`                Arquivo do tipo DLL
  `0x1000`   `IMAGE_FILE_SYSTEM`             Indica arquivo de sistema

As flags são bits de um campo. Para verificar uma flag, normalmente se
utiliza uma operação AND bit a bit, e não uma comparação com o valor
total do campo.

------------------------------------------------------------------------

## 5. `IMAGE_OPTIONAL_HEADER`

Apesar do nome, o **Optional Header é essencial** para executáveis PE.
Ele contém dados que o carregador utiliza para preparar a imagem.

Há versões PE32 e PE32+, associadas normalmente a x86 e x64,
respectivamente. Alguns campos mudam de tamanho ou posição entre as
versões.

### 5.1 `Magic`

  Valor      Formato
  ---------- ---------
  `0x010B`   PE32
  `0x020B`   PE32+

Esse campo é uma forma direta de identificar qual variante do Optional
Header está presente.

### 5.2 Campos importantes

  -----------------------------------------------------------------------
  Campo                               Função
  ----------------------------------- -----------------------------------
  `MajorLinkerVersion`                Versão principal do linker

  `SizeOfCode`                        Tamanho agregado indicado para o
                                      código

  `SizeOfInitializedData`             Tamanho indicado para dados
                                      inicializados

  `AddressOfEntryPoint`               RVA do ponto de entrada

  `BaseOfCode`                        RVA inicial da região de código

  `BaseOfData`                        Campo presente em PE32; não existe
                                      no PE32+

  `ImageBase`                         Endereço virtual preferencial de
                                      carregamento

  `SectionAlignment`                  Alinhamento das seções na memória

  `FileAlignment`                     Alinhamento dos dados das seções no
                                      arquivo

  `SizeOfImage`                       Tamanho da imagem quando carregada
                                      na memória

  `SizeOfHeaders`                     Tamanho combinado dos cabeçalhos no
                                      arquivo

  `CheckSum`                          Campo de checksum

  `Subsystem`                         Subsistema esperado pela imagem

  `DllCharacteristics`                Flags relacionadas a
                                      características e mitigações

  `NumberOfRvaAndSizes`               Quantidade de entradas válidas na
                                      tabela de diretórios

  `DataDirectory`                     Array com diretórios de dados da
                                      imagem
  -----------------------------------------------------------------------

### 5.3 `AddressOfEntryPoint` --- Entry Point

O `AddressOfEntryPoint` contém um **RVA**, não uma VA absoluta. Ele
indica o ponto de entrada da imagem no contexto do carregamento.

De forma simplificada:

``` text
EntryPoint VA = ImageBase + AddressOfEntryPoint
```

O ponto de entrada não deve ser confundido automaticamente com a função
`main` de um programa C/C++. Em executáveis, normalmente existe código
de inicialização do runtime antes de a execução chegar à função
principal da aplicação. Em DLLs, o ponto de entrada está relacionado à
rotina de inicialização da DLL; drivers possuem convenções próprias.

### 5.4 `ImageBase`

É o endereço virtual preferencial no qual a imagem gostaria de ser
carregada.

O material cita como exemplos tradicionais:

-   Executável: `0x400000`;
-   DLL: `0x10000000`.

Esses valores são exemplos, não regras fixas. O endereço real pode ser
diferente, por exemplo, quando o ASLR está habilitado.

### 5.5 `SectionAlignment` e `FileAlignment`

Esses campos definem alinhamentos em contextos diferentes:

-   `FileAlignment`: alinhamento dos dados das seções no arquivo em
    disco;
-   `SectionAlignment`: alinhamento das seções quando a imagem é
    carregada na memória.

O material cita `0x200` como exemplo típico de `FileAlignment` e
`0x1000` como exemplo típico de `SectionAlignment`. Os valores efetivos
devem ser lidos do cabeçalho.

### 5.6 `SizeOfImage` e `SizeOfHeaders`

-   `SizeOfImage`: tamanho total da imagem no espaço virtual,
    considerando o alinhamento das seções;
-   `SizeOfHeaders`: tamanho combinado dos cabeçalhos armazenados no
    arquivo, alinhado conforme as regras do formato.

Não confunda o tamanho do arquivo no disco com o tamanho da imagem
carregada na memória: eles podem ser diferentes.

### 5.7 `Subsystem`

O campo identifica o subsistema para o qual a imagem foi construída. O
material apresenta:

  Valor   Significado
  ------- -----------------
  `1`     Native
  `2`     Windows GUI
  `3`     Windows Console

### 5.8 `DllCharacteristics` e mitigações

O campo `DllCharacteristics` contém flags importantes para
características de segurança.

  -----------------------------------------------------------------------------------------
  Valor                   Flag                                      Interpretação
  ----------------------- ----------------------------------------- -----------------------
  `0x0040`                `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`   Compatibilidade com
                                                                    ASLR

  `0x0100`                `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`      Compatibilidade com DEP
                                                                    / NX

  `0x0400`                `IMAGE_DLLCHARACTERISTICS_NO_SEH`         Indica ausência de
                                                                    suporte a SEH
                                                                    tradicional na imagem

  `0x4000`                `IMAGE_DLLCHARACTERISTICS_GUARD_CF`       Indica uso de Control
                                                                    Flow Guard
  -----------------------------------------------------------------------------------------

**Importante:** a presença de uma flag no PE informa uma característica
declarada pela imagem. Ela não deve ser interpretada isoladamente como
prova de que uma proteção está efetivamente ativa em toda situação de
execução.

------------------------------------------------------------------------

## 6. `IMAGE_DATA_DIRECTORY`

O `DataDirectory` é um array de entradas que aponta para estruturas
importantes dentro da imagem. Cada entrada possui 8 bytes:

``` c
typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY;
```

-   `VirtualAddress`: RVA do diretório;
-   `Size`: tamanho do diretório.

O nome `VirtualAddress` pode causar confusão: nesse contexto, o valor
armazenado é um **RVA**, não necessariamente uma VA absoluta.

### 6.1 Diretórios mais relevantes

  ------------------------------------------------------------------------
                        Índice Diretório             Conteúdo / finalidade
  ---------------------------- --------------------- ---------------------
                         `[0]` Export Table          Informações sobre
                                                     funções exportadas

                         `[1]` Import Table          DLLs e funções
                                                     importadas

                         `[2]` Resource Table        Recursos, como
                                                     ícones, strings e
                                                     manifestos

                         `[3]` Exception Table       Informações de unwind
                                                     e exceções,
                                                     especialmente
                                                     relevantes em x64

                         `[4]` Certificate Table     Dados de assinatura
                                                     Authenticode

                         `[5]` Base Relocation Table Informações para
                                                     aplicar relocations

                         `[6]` Debug Directory       Informações de
                                                     depuração

                         `[9]` TLS Table             Informações e
                                                     callbacks de Thread
                                                     Local Storage

                        `[10]` Load Config           Dados de configuração
                                                     do carregador e
                                                     recursos de segurança

                        `[12]` IAT                   Import Address Table

                        `[14]` CLR Runtime Header    Metadados
                                                     relacionados ao
                                                     runtime .NET
  ------------------------------------------------------------------------

Nem todos os índices foram listados no material. A tabela acima mantém
os índices nele apresentados.

### 6.2 Por que os Data Directories são importantes?

Eles funcionam como um índice para localizar estruturas específicas do
PE. Em vez de procurar manualmente por imports, exports, recursos ou
relocations, o parser consulta o diretório correspondente e segue o RVA
indicado.

**Observação importante sobre o Certificate Table:** ao contrário da
maioria dos diretórios, o campo `VirtualAddress` dessa entrada
representa um **offset no arquivo**, não um RVA para uma região mapeada
normalmente na memória. Essa particularidade deve ser considerada ao
escrever um parser.

------------------------------------------------------------------------

## 7. `IMAGE_SECTION_HEADER`

Após o Optional Header ficam os cabeçalhos das seções. A quantidade é
informada por `NumberOfSections`, e cada `IMAGE_SECTION_HEADER` possui
40 bytes.

Cada cabeçalho descreve uma região lógica do arquivo e como ela deve ser
organizada na memória.

### 7.1 Campos principais

  --------------------------------------------------------------------------------
  Offset           Campo                                  Tamanho Descrição
  ---------------- ------------------------ --------------------- ----------------
  `+0x00`          `Name[8]`                              8 bytes Nome da seção

  `+0x08`          `VirtualSize`                            DWORD Tamanho usado
                                                                  pela seção na
                                                                  memória

  `+0x0C`          `VirtualAddress`                         DWORD RVA da seção na
                                                                  memória

  `+0x10`          `SizeOfRawData`                          DWORD Tamanho dos
                                                                  dados da seção
                                                                  no arquivo

  `+0x14`          `PointerToRawData`                       DWORD Offset dos dados
                                                                  da seção no
                                                                  arquivo

  `+0x18`          `PointerToRelocations`                   DWORD Ponteiro para
                                                                  relocations COFF

  `+0x24`          `Characteristics`                        DWORD Flags e
                                                                  permissões da
                                                                  seção
  --------------------------------------------------------------------------------

### 7.2 Seções comuns

  -----------------------------------------------------------------------
  Seção                               Uso comum
  ----------------------------------- -----------------------------------
  `.text`                             Código executável

  `.rdata`                            Dados normalmente somente para
                                      leitura

  `.data`                             Dados inicializados e modificáveis

  `.bss`                              Dados não inicializados ou
                                      representados como espaço a ser
                                      disponibilizado

  `.reloc`                            Informações de relocação

  `.rsrc`                             Recursos, como ícones e manifestos
  -----------------------------------------------------------------------

Os nomes são convenções comuns, não uma exigência de que todo PE use
exatamente essas seções.

### 7.3 Permissões e flags

  ------------------------------------------------------------------------------------
  Valor                   Flag                                 Significado
  ----------------------- ------------------------------------ -----------------------
  `0x00000020`            `IMAGE_SCN_CNT_CODE`                 Seção contém código

  `0x00000040`            `IMAGE_SCN_CNT_INITIALIZED_DATA`     Contém dados
                                                               inicializados

  `0x00000080`            `IMAGE_SCN_CNT_UNINITIALIZED_DATA`   Contém dados não
                                                               inicializados

  `0x20000000`            `IMAGE_SCN_MEM_EXECUTE`              Permissão de execução

  `0x40000000`            `IMAGE_SCN_MEM_READ`                 Permissão de leitura

  `0x80000000`            `IMAGE_SCN_MEM_WRITE`                Permissão de escrita
  ------------------------------------------------------------------------------------

### 7.4 Combinações comuns

  Seção        Characteristics Interpretação
  ---------- ----------------- ---------------------------------------------
  `.text`         `0x60000020` Código + leitura + execução
  `.rdata`        `0x40000040` Dados inicializados + leitura
  `.data`         `0xC0000040` Dados inicializados + leitura + escrita
  `.bss`          `0xC0000080` Dados não inicializados + leitura + escrita
  `.reloc`        `0x42000040` Dados de relocação + leitura
  `.rsrc`         `0x40000040` Recursos + leitura

As permissões finais de memória também dependem do carregador e das
regras de mapeamento. As flags do cabeçalho são informações importantes,
mas não substituem a inspeção das proteções efetivas das páginas em
execução.

------------------------------------------------------------------------

## 8. Imports --- `IMAGE_IMPORT_DESCRIPTOR`

A Import Table descreve as DLLs e funções das quais o programa depende.

O diretório de imports é localizado por `DataDirectory[1]`. Cada DLL
importada possui uma estrutura `IMAGE_IMPORT_DESCRIPTOR` de 20 bytes. A
lista termina com uma entrada preenchida com zeros.

### 8.1 Campos

  Offset    Campo                  Descrição
  --------- ---------------------- -----------------------------------
  `+0x00`   `OriginalFirstThunk`   RVA da Import Lookup Table (ILT)
  `+0x04`   `TimeDateStamp`        Timestamp relacionado a binding
  `+0x08`   `ForwarderChain`       Informação de forwarders
  `+0x0C`   `Name`                 RVA do nome da DLL
  `+0x10`   `FirstThunk`           RVA da Import Address Table (IAT)

### 8.2 ILT e IAT

A **Import Lookup Table (ILT)** contém informações usadas para
identificar as funções importadas. A **Import Address Table (IAT)** é a
tabela de endereços usada pelo código para acessar essas funções.

Uma entrada pode representar:

-   importação pelo nome, apontando para uma estrutura
    `IMAGE_IMPORT_BY_NAME`;
-   importação por ordinal, identificada por um bit especial da entrada.

A estrutura `IMAGE_IMPORT_BY_NAME` contém:

``` c
typedef struct _IMAGE_IMPORT_BY_NAME {
    WORD Hint;
    BYTE Name[1];
} IMAGE_IMPORT_BY_NAME;
```

-   `Hint`: índice sugerido para acelerar a busca na tabela de exports;
-   `Name`: nome da função importada, terminado em NUL.

A identificação de import por ordinal utiliza o bit mais significativo
da entrada, cuja posição depende da arquitetura: bit 31 em PE32 ou bit
63 em PE32+.

### 8.3 O que acontece durante o carregamento?

De forma simplificada:

1.  O carregador identifica a DLL necessária.
2.  Localiza e carrega a dependência, se necessário.
3.  Resolve a função importada.
4.  Preenche as entradas da IAT com os endereços virtuais
    correspondentes.
5.  O código pode chamar a função por meio da entrada da IAT.

O material destaca que, antes do carregamento, `OriginalFirstThunk` e
`FirstThunk` normalmente apontam para informações de lookup
equivalentes. Após a resolução, as entradas da IAT passam a conter os
endereços das funções.

**Ressalva:** em alguns arquivos, `OriginalFirstThunk` pode ser zero;
nesse caso, o carregador pode usar `FirstThunk` como fonte para a
resolução inicial.

------------------------------------------------------------------------

## 9. Exports --- `IMAGE_EXPORT_DIRECTORY`

A Export Table descreve as funções que uma DLL disponibiliza para outros
módulos.

Ela é localizada por `DataDirectory[0]`.

### 9.1 Campos e tabelas principais

  -----------------------------------------------------------------------
  Campo                               Função
  ----------------------------------- -----------------------------------
  `Name`                              RVA do nome da DLL

  `NumberOfFunctions`                 Quantidade de entradas na tabela de
                                      funções

  `NumberOfNames`                     Quantidade de funções exportadas
                                      por nome

  `AddressOfFunctions`                RVA da tabela de endereços das
                                      funções

  `AddressOfNames`                    RVA da tabela de nomes

  `AddressOfNameOrdinals`             RVA da tabela que relaciona nomes a
                                      ordinais
  -----------------------------------------------------------------------

Uma DLL pode exportar funções por nome, por ordinal ou por ambos. Por
isso, `NumberOfFunctions` e `NumberOfNames` não precisam ser iguais.

### 9.2 Resolução de uma função exportada

O processo conceitual para localizar uma função pelo nome é:

1.  Percorrer a tabela de nomes até encontrar o nome desejado.
2.  Usar o índice correspondente em `AddressOfNameOrdinals`.
3.  Obter o índice da função na tabela `AddressOfFunctions`.
4.  Ler o RVA da função.
5.  Somar o RVA à base da imagem carregada para obter a VA.

``` text
Function VA = ImageBase + Function RVA
```

Essa lógica é relevante para ferramentas que inspecionam exports e para
compreender mecanismos de resolução dinâmica de APIs.

**Atenção:** exports encaminhados (*forwarded exports*) são um caso
especial. O RVA da entrada pode apontar para uma string que encaminha a
função para outro módulo, em vez de apontar diretamente para código
executável.

------------------------------------------------------------------------

## 10. RVA, VA e File Offset

Essa distinção é fundamental para analisar um PE corretamente.

### 10.1 Definições

  -----------------------------------------------------------------------
  Termo                               Significado
  ----------------------------------- -----------------------------------
  **RVA (Relative Virtual Address)**  Deslocamento relativo à base da
                                      imagem na memória

  **VA (Virtual Address)**            Endereço virtual absoluto no
                                      processo

  **File Offset**                     Posição em bytes dentro do arquivo
                                      armazenado em disco
  -----------------------------------------------------------------------

A relação entre RVA e VA é:

``` text
VA = ImageBase + RVA
```

Exemplo hipotético:

``` text
ImageBase = 0x400000
RVA       = 0x001000
VA        = 0x401000
```

O exemplo mostra que um RVA não é, por si só, um endereço virtual
absoluto.

### 10.2 Conversão de RVA para File Offset

Para uma RVA que esteja dentro dos dados armazenados de uma seção, a
conversão é:

``` text
File Offset = PointerToRawData + (RVA - VirtualAddress)
```

Onde:

-   `PointerToRawData`: início dos dados da seção no arquivo;
-   `VirtualAddress`: início da seção no espaço virtual;
-   `RVA`: endereço relativo que queremos localizar.

### 10.3 Exemplo numérico

Considere uma seção hipotética:

  Campo                     Valor
  -------------------- ----------
  `VirtualAddress`       `0x1000`
  `PointerToRawData`     `0x0400`
  RVA procurada          `0x1250`

Cálculo:

``` text
File Offset = 0x0400 + (0x1250 - 0x1000)
File Offset = 0x0400 + 0x0250
File Offset = 0x0650
```

Portanto, a RVA `0x1250` corresponde ao offset `0x650` no arquivo,
considerando que ela esteja dentro dos dados brutos dessa seção.

### 10.4 Limitação importante

Nem toda RVA possui um byte correspondente no arquivo. Uma seção pode
ter `VirtualSize` maior que `SizeOfRawData`; a parte excedente pode
existir apenas como espaço virtual inicializado pelo carregador.
Cabeçalhos e diretórios especiais também exigem tratamento próprio.

Por isso, um conversor robusto precisa verificar:

-   se a RVA pertence aos cabeçalhos ou a uma seção;
-   se está dentro dos limites virtuais da seção;
-   se o byte correspondente existe nos dados brutos do arquivo;
-   se os cálculos não causam overflow nem ultrapassam o tamanho do
    buffer.

------------------------------------------------------------------------

## 11. Esqueleto de parsing apresentado no material

O exemplo abaixo demonstra como navegar pelas principais estruturas de
uma imagem PE já mapeada em um buffer. Ele pressupõe uma imagem PE64
válida em formato compatível com o acesso por RVA usado no exemplo.

``` c
BYTE* base = (BYTE*)LoadedOrMappedPE;

IMAGE_DOS_HEADER* dos =
    (IMAGE_DOS_HEADER*)base;

IMAGE_NT_HEADERS64* nt =
    (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);

IMAGE_FILE_HEADER* fh =
    &nt->FileHeader;

IMAGE_OPTIONAL_HEADER64* oh =
    &nt->OptionalHeader;

// Cabeçalhos das seções.
IMAGE_SECTION_HEADER* sections =
    IMAGE_FIRST_SECTION(nt);

// Diretório de imports.
IMAGE_DATA_DIRECTORY* importDir =
    &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

IMAGE_IMPORT_DESCRIPTOR* imp =
    (IMAGE_IMPORT_DESCRIPTOR*)(base + importDir->VirtualAddress);

// Percorre as DLLs importadas.
for (; imp->Name; imp++) {
    char* dllName = (char*)(base + imp->Name);

    IMAGE_THUNK_DATA64* iat =
        (IMAGE_THUNK_DATA64*)(base + imp->FirstThunk);

    IMAGE_THUNK_DATA64* ilt =
        (IMAGE_THUNK_DATA64*)(base + imp->OriginalFirstThunk);

    // Percorre as funções importadas.
    for (; ilt->u1.AddressOfData; ilt++, iat++) {
        IMAGE_IMPORT_BY_NAME* ibn =
            (IMAGE_IMPORT_BY_NAME*)(base + ilt->u1.AddressOfData);

        printf("%s!%s\n", dllName, ibn->Name);
    }
}
```

### 11.1 O que esse código faz?

1.  Interpreta o início do buffer como `IMAGE_DOS_HEADER`.
2.  Usa `e_lfanew` para localizar os cabeçalhos NT.
3.  Obtém o File Header e o Optional Header.
4.  Localiza os cabeçalhos das seções.
5.  Consulta `DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]`.
6.  Percorre os descritores de DLLs importadas.
7.  Percorre as entradas da ILT e exibe o nome da DLL e da função.

### 11.2 Cuidados ao transformar o exemplo em um parser real

O trecho é um esqueleto didático, não um parser seguro para arquivos
arbitrários. Antes de desreferenciar qualquer ponteiro, valide:

-   tamanho mínimo do buffer;
-   assinatura `MZ`;
-   se `e_lfanew` está dentro do buffer;
-   assinatura `PE\0\0`;
-   arquitetura e `Magic` do Optional Header;
-   tamanho do Optional Header;
-   quantidade e limites dos cabeçalhos de seção;
-   RVA e tamanho de cada Data Directory;
-   strings terminadas em NUL dentro dos limites do buffer;
-   limites das tabelas ILT e IAT.

Também é necessário distinguir um **arquivo PE em disco** de uma
**imagem PE mapeada na memória**. No arquivo em disco, RVAs geralmente
precisam ser convertidas em file offsets antes de acessar os bytes. Em
uma imagem mapeada conforme o layout de memória, o acesso por
`base + RVA` é o modelo usado no exemplo.

------------------------------------------------------------------------

## 12. Como as partes se relacionam

O fluxo abaixo resume a navegação lógica pelas estruturas:

``` mermaid
flowchart TD
    A["Arquivo PE"] --> B["IMAGE_DOS_HEADER"]
    B --> C["e_lfanew"]
    C --> D["IMAGE_NT_HEADERS"]
    D --> E["IMAGE_FILE_HEADER"]
    D --> F["IMAGE_OPTIONAL_HEADER"]
    F --> G["DataDirectory"]
    D --> H["Section Headers"]
    G --> I["Import / Export / Resource / Relocation / TLS..."]
    H --> J["Seções: .text, .data, .rdata, .rsrc..."]
```

Uma forma prática de memorizar:

-   O **DOS Header** ajuda a encontrar os cabeçalhos NT.
-   O **File Header** informa características gerais do binário.
-   O **Optional Header** descreve como a imagem deve ser carregada e
    aponta para diretórios.
-   Os **Section Headers** descrevem as regiões do arquivo e da memória.
-   Os **Data Directories** apontam para estruturas como imports e
    exports.
-   A **IAT** contém os endereços resolvidos das funções importadas após
    o trabalho do carregador.

------------------------------------------------------------------------

## 13. Aplicação em análise de malware e engenharia reversa

Conhecer o formato PE permite fazer perguntas úteis durante a análise de
um executável:

  O que investigar                       Onde observar
  -------------------------------------- -------------------------------------
  O binário é x86, x64 ou ARM64?         `IMAGE_FILE_HEADER.Machine`
  É EXE ou DLL?                          `IMAGE_FILE_HEADER.Characteristics`
  Onde começa o código de entrada?       `AddressOfEntryPoint`
  Qual é a base preferencial?            `ImageBase`
  Há flags de ASLR, DEP/NX ou CFG?       `DllCharacteristics`
  Quais DLLs e funções são importadas?   Import Table / IAT
  Quais funções uma DLL disponibiliza?   Export Table
  Onde ficam código e dados?             Section Headers
  Há callbacks TLS?                      TLS Directory
  Há informações de relocação?           Base Relocation Directory

### Ferramentas úteis para inspeção

-   **PE-bear:** visualização de cabeçalhos, diretórios e seções;
-   **DIE (Detect It Easy):** identificação de formato, compilador e
    possíveis empacotadores;
-   **CFF Explorer:** inspeção e edição de estruturas PE;
-   **WinDbg:** análise de módulos e memória durante a execução;
-   **dumpbin:** ferramenta da Microsoft para inspecionar informações de
    arquivos binários.

Use essas ferramentas para comparar os valores exibidos com os campos
descritos neste capítulo.

------------------------------------------------------------------------

## 14. Resumo --- o que você precisa memorizar

1.  **PE** é o formato de executáveis, DLLs e outros binários do
    Windows.
2.  **`MZ` (`0x5A4D`)** identifica o início do cabeçalho DOS.
3.  **`e_lfanew`** aponta para a assinatura e os cabeçalhos NT.
4.  **`PE\0\0` (`0x00004550`)** é a assinatura dos cabeçalhos NT.
5.  **`Machine`** identifica a arquitetura; **`NumberOfSections`**
    informa a quantidade de seções.
6.  **`Magic`** diferencia PE32 (`0x010B`) de PE32+ (`0x020B`).
7.  **`AddressOfEntryPoint` é um RVA**, não uma VA.
8.  **`ImageBase + RVA = VA`**.
9.  **`DataDirectory`** aponta para estruturas como imports, exports,
    recursos e relocations.
10. **ILT** ajuda a identificar imports; **IAT** é usada para acessar os
    endereços resolvidos.
11. **Section Headers** descrevem localização, tamanho e características
    das seções.
12. **RVA, VA e File Offset são conceitos diferentes** e não devem ser
    confundidos.

------------------------------------------------------------------------

## 15. Questões de fixação

Tente responder sem consultar o capítulo. Depois, volte ao conteúdo para
conferir.

1.  Qual é a função do campo `e_lfanew` e por que ele é importante para
    encontrar os cabeçalhos NT?
2.  Qual é a diferença entre `IMAGE_FILE_HEADER` e
    `IMAGE_OPTIONAL_HEADER`?
3.  Como identificar se um arquivo usa PE32 ou PE32+?
4.  Qual é a diferença entre RVA, VA e File Offset?
5.  Qual é a função da Import Table e o que acontece com a IAT durante o
    carregamento?
6.  Para que servem `SectionAlignment` e `FileAlignment`?
7.  Onde você procuraria informações sobre DLLs importadas, funções
    exportadas e permissões de uma seção?

------------------------------------------------------------------------

## 16. Exercício prático

### Objetivo

Inspecionar um executável Windows e localizar informações básicas de sua
estrutura PE.

### Etapa 1 --- Identificação

Abra um executável de laboratório no PE-bear ou CFF Explorer e registre:

-   assinatura DOS;
-   valor de `e_lfanew`;
-   assinatura PE;
-   arquitetura (`Machine`);
-   tipo PE32 ou PE32+ (`Magic`);
-   quantidade de seções.

### Etapa 2 --- Optional Header

Localize e registre:

-   `AddressOfEntryPoint`;
-   `ImageBase`;
-   `SectionAlignment`;
-   `FileAlignment`;
-   `SizeOfImage`;
-   `Subsystem`;
-   flags de `DllCharacteristics`.

### Etapa 3 --- Seções

Para cada seção, anote:

-   nome;
-   `VirtualAddress`;
-   `VirtualSize`;
-   `PointerToRawData`;
-   `SizeOfRawData`;
-   permissões indicadas em `Characteristics`.

Identifique qual seção contém código e quais parecem conter dados.

### Etapa 4 --- Imports

Abra a Import Table e identifique:

-   pelo menos três DLLs importadas, se houver;
-   algumas funções importadas por cada DLL;
-   se as importações aparecem por nome ou ordinal.

### Etapa 5 --- Conclusão

Escreva um pequeno relatório respondendo:

1.  Qual é a arquitetura do binário?
2.  Qual é seu Entry Point em RVA?
3.  Qual seria a VA preferencial do Entry Point, calculada por
    `ImageBase + AddressOfEntryPoint`?
4.  Quais são as principais seções?
5.  Quais dependências e APIs chamaram sua atenção?

> **Segurança:** faça o exercício com um binário conhecido e confiável,
> preferencialmente em uma VM de laboratório. A inspeção estática não
> exige executar o arquivo.

------------------------------------------------------------------------

## 17. Glossário rápido

  -----------------------------------------------------------------------
  Termo                               Significado
  ----------------------------------- -----------------------------------
  PE                                  Portable Executable

  DOS Header                          Cabeçalho inicial legado do formato

  NT Headers                          Conjunto de cabeçalhos iniciado
                                      pela assinatura `PE\0\0`

  COFF                                Common Object File Format

  RVA                                 Relative Virtual Address

  VA                                  Virtual Address

  IAT                                 Import Address Table

  ILT                                 Import Lookup Table

  EAT                                 Export Address Table

  DLL                                 Dynamic-Link Library

  Entry Point                         Ponto de entrada indicado pela
                                      imagem

  ASLR                                Address Space Layout Randomization

  DEP / NX                            Proteção que impede execução em
                                      páginas marcadas como não
                                      executáveis

  CFG                                 Control Flow Guard

  TLS                                 Thread Local Storage
  -----------------------------------------------------------------------

