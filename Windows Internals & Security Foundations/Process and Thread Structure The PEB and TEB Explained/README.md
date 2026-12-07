# PEB e TEB --- Estruturas de Processo e Thread no Windows

## 1. Conceito principal

O Windows mantém duas estruturas importantes em User Mode:

-   **PEB (Process Environment Block):** uma estrutura por processo, com
    informações sobre o próprio processo.
-   **TEB (Thread Environment Block):** uma estrutura por thread, com
    informações sobre a thread atual.

Elas são criadas pelo sistema operacional e podem ser consultadas
diretamente em User Mode. Por isso, muitas informações podem ser obtidas
sem realizar uma system call.

**Memorize:** PEB = processo; TEB = thread.

## 2. Como acessar PEB e TEB

No Windows x64, o registrador de segmento `GS` é usado para acessar
informações da thread atual. No Windows x86, utiliza-se `FS`.

  Informação            x64           x86
  --------------------- ------------- -------------
  Endereço do TEB       `GS:[0x00]`   `FS:[0x00]`
  Ponteiro para o PEB   `GS:[0x60]`   `FS:[0x30]`
  TEB.Self              `GS:[0x30]`   `FS:[0x18]`

Exemplo em C/C++ com MSVC:

``` cpp
#ifdef _WIN64
    PPEB peb = (PPEB)__readgsqword(0x60);
#else
    PPEB peb = (PPEB)__readfsdword(0x30);
#endif

PTEB teb = NtCurrentTeb();
```

O exemplo ilustra o acesso em cada arquitetura. Para usar os tipos `PEB`
e `TEB`, é necessário ter as declarações adequadas disponíveis no
projeto.

## 3. PEB --- informações importantes

O PEB contém informações sobre o processo, como endereço base do
executável, módulos carregados, parâmetros de inicialização e alguns
campos relacionados à depuração.

  ------------------------------------------------------------------------
                    Offset x64 Campo                 Para que serve
  ---------------------------- --------------------- ---------------------
                      `+0x002` `BeingDebugged`       Indica se o processo
                                                     está marcado como
                                                     depurado

                      `+0x010` `ImageBaseAddress`    Endereço base do
                                                     executável principal

                      `+0x018` `Ldr`                 Ponteiro para as
                                                     listas de módulos
                                                     carregados

                      `+0x020` `ProcessParameters`   Parâmetros, caminho,
                                                     linha de comando e
                                                     ambiente

                      `+0x0BC` `NtGlobalFlag`        Flags relacionadas ao
                                                     comportamento do
                                                     processo/heap

                      `+0x120` `OSBuildNumber`       Número do build do
                                                     Windows
  ------------------------------------------------------------------------

**Atenção:** offsets internos do PEB podem mudar entre versões e builds
do Windows. Use símbolos e ferramentas de depuração para confirmar os
offsets da versão analisada.

## 4. PEB_LDR_DATA --- módulos carregados

O campo `PEB.Ldr` aponta para `PEB_LDR_DATA`, que mantém listas
duplamente encadeadas de módulos carregados no processo.

As três listas principais são:

-   `InLoadOrderModuleList` --- ordem de carregamento;
-   `InMemoryOrderModuleList` --- ordem relacionada ao mapeamento em
    memória;
-   `InInitializationOrderModuleList` --- ordem de inicialização.

Cada entrada é uma estrutura `LDR_DATA_TABLE_ENTRY`. Entre seus campos
importantes estão:

  Campo           Significado
  --------------- ---------------------------------------------
  `DllBase`       Endereço base do módulo na memória
  `EntryPoint`    Ponto de entrada do módulo
  `SizeOfImage`   Tamanho da imagem mapeada
  `FullDllName`   Caminho completo do módulo
  `BaseDllName`   Nome do arquivo, por exemplo `kernel32.dll`

**Por que isso importa?** A lista permite entender quais módulos o
processo tem carregados e onde eles estão mapeados. Técnicas de análise
e loaders também podem consultar essas listas para localizar módulos.

Não presuma que uma ordem específica de módulos será invariável em todos
os processos e versões do Windows.

## 5. ProcessParameters

`PEB.ProcessParameters` aponta para `RTL_USER_PROCESS_PARAMETERS`, que
reúne informações sobre como o processo foi iniciado.

Campos relevantes:

-   `ImagePathName` --- caminho da imagem;
-   `CommandLine` --- linha de comando;
-   `CurrentDirectory` --- diretório atual;
-   `Environment` --- bloco de variáveis de ambiente.

Esses campos ajudam ferramentas e componentes do sistema a consultar
informações de inicialização do processo.

## 6. TEB --- informações da thread

Existe um TEB para cada thread. Ele contém informações como
identificadores, ponteiro para o PEB, estado de erro e limites da stack.

  ------------------------------------------------------------------------------
                    Offset x64 Campo                       Para que serve
  ---------------------------- --------------------------- ---------------------
                      `+0x000` `NtTib`                     Informações básicas
                                                           da thread, incluindo
                                                           stack

                      `+0x040` `ClientId.UniqueProcess`    PID do processo

                      `+0x048` `ClientId.UniqueThread`     TID da thread

                      `+0x060` `ProcessEnvironmentBlock`   Ponteiro para o PEB

                      `+0x068` `LastErrorValue`            Valor consultado por
                                                           `GetLastError()`

                      `+0x100` `TlsSlots`                  Slots de Thread Local
                                                           Storage

                     `+0x1250` `LastStatusValue`           Último NTSTATUS
                                                           armazenado nesse
                                                           campo, conforme a
                                                           referência
  ------------------------------------------------------------------------------

### NT_TIB e stack

O início do TEB contém `NT_TIB`, que inclui:

-   `StackBase` --- limite superior da stack;
-   `StackLimit` --- limite inferior da stack;
-   `Self` --- ponteiro para a própria estrutura.

No x86, `ExceptionList` está relacionado à cadeia SEH. No x64, o
tratamento de exceções utiliza principalmente informações tabulares, e
não uma cadeia SEH encadeada no TEB.

## 7. Campos relacionados a anti-debugging

O material destaca dois campos do PEB:

### `BeingDebugged`

-   Offset x64: `+0x002`;
-   Valor `1`: processo marcado como depurado;
-   Valor `0`: processo não marcado como depurado por esse indicador.

A API `IsDebuggerPresent()` consulta essa informação.

### `NtGlobalFlag`

-   Offset x64 indicado na referência: `+0x0BC`;
-   Offset x86 indicado na referência: `+0x068`.

A referência cita três flags de heap que podem aparecer em determinados
cenários de depuração:

  Flag                                Valor
  -------------------------------- --------
  `FLG_HEAP_ENABLE_TAIL_CHECK`       `0x10`
  `FLG_HEAP_ENABLE_FREE_CHECK`       `0x20`
  `FLG_HEAP_VALIDATE_PARAMETERS`     `0x40`

A combinação dessas flags é `0x70`.

**Importante:** esses indicadores não são prova definitiva de que existe
um debugger. O comportamento pode variar conforme a forma de
inicialização, a versão do Windows e a configuração do processo. Não use
um único campo como detector infalível.

## 8. Relação com análise de malware e engenharia reversa

O PEB e o TEB aparecem frequentemente em estudos de:

-   **PEB walk:** navegação pelas listas do PEB para identificar módulos
    carregados;
-   **Resolução de APIs:** análise de como um código localiza exports de
    DLLs;
-   **Reflective loading:** compreensão de como um loader pode localizar
    módulos e funções;
-   **Anti-debugging:** análise de verificações baseadas em
    `BeingDebugged` e `NtGlobalFlag`;
-   **Análise de módulos:** comparação entre listas de módulos e regiões
    efetivamente mapeadas na memória.

Um ponto importante para análise defensiva: uma DLL pode continuar
mapeada na memória mesmo que sua entrada tenha sido removida das listas
do PEB. Por isso, ferramentas que dependem apenas dessas listas podem
não enxergar todos os módulos presentes. A comparação com informações de
memória pode revelar inconsistências.

## 9. O que precisa ser lembrado

1.  **PEB é por processo; TEB é por thread.**
2.  Em x64, `GS:[0x60]` aponta para o PEB e `GS:[0x00]` para o TEB.
3.  Em x86, os acessos equivalentes usam `FS:[0x30]` e `FS:[0x00]`.
4.  `PEB.Ldr` permite consultar as listas de módulos carregados.
5.  `PEB.ProcessParameters` contém linha de comando, caminho e ambiente.
6.  `TEB.ClientId` contém PID e TID; `TEB.ProcessEnvironmentBlock`
    aponta para o PEB.
7.  `BeingDebugged` e `NtGlobalFlag` são campos relevantes em estudos de
    anti-debugging, mas não são indicadores infalíveis.
8.  Os offsets podem variar entre builds: confirme-os com símbolos da
    versão analisada.

## 10. Fixação

1.  Qual é a diferença entre PEB e TEB?
2.  Em um processo x64, qual acesso via `GS` permite obter o ponteiro
    para o PEB?
3.  Qual campo do PEB aponta para as listas de módulos carregados?
4.  Onde ficam a linha de comando e o caminho da imagem do processo?
5.  Quais informações podem ser obtidas de `TEB.ClientId`?
6.  O que indicam `BeingDebugged` e `NtGlobalFlag`, e por que não devem
    ser tratados como prova definitiva?

## 11. Exercício prático

Com um processo de laboratório aberto no WinDbg:

1.  Identifique o endereço do PEB e do TEB da thread atual.
2.  Consulte os campos `ImageBaseAddress`, `Ldr` e `ProcessParameters`
    do PEB.
3.  Consulte PID, TID e limites da stack no TEB/NT_TIB.
4.  Examine as listas de módulos e compare os nomes com os módulos
    exibidos pelo debugger.

**Objetivo:** conseguir explicar a diferença entre PEB e TEB e localizar
as informações mais importantes de cada estrutura sem depender de
decorar todos os offsets.
