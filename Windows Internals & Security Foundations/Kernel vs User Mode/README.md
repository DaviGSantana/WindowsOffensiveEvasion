# Kernel Mode vs. User Mode --- System Calls

## 1. Conceito principal

O Windows separa a execução entre dois níveis de privilégio:

  Modo                Ring O que executa
  ----------------- ------ ----------------------------------------
  **User Mode**          3 Aplicações, serviços e DLLs de usuário
  **Kernel Mode**        0 Kernel (`ntoskrnl.exe`), HAL e drivers

Os níveis Ring 1 e Ring 2 existem na arquitetura x86, mas não são usados
pelo Windows convencional.

**Ideia essencial:** aplicações em User Mode não podem acessar
diretamente recursos privilegiados do kernel. Quando precisam de uma
operação protegida, solicitam o serviço ao sistema operacional por meio
de uma **system call**.

## 2. Por que essa separação existe?

-   **Estabilidade:** uma falha em um aplicativo normalmente afeta o
    próprio processo; uma falha grave no kernel ou em um driver pode
    derrubar o sistema (BSOD).
-   **Segurança:** o kernel valida permissões antes de permitir
    operações protegidas, como acessar outro processo.
-   **Isolamento:** cada processo possui seu próprio espaço de
    endereçamento virtual. O espaço do kernel é protegido contra acesso
    comum em User Mode.

## 3. O que fica em cada modo?

**User Mode (Ring 3)** - Aplicações e serviços. - DLLs Win32, como
`kernel32.dll`, `KernelBase.dll`, `user32.dll` e `advapi32.dll`. -
`ntdll.dll`, que contém os stubs das Native APIs usados para solicitar
serviços ao kernel.

**Kernel Mode (Ring 0)** - `ntoskrnl.exe`: núcleo do Windows. -
`hal.dll`: Hardware Abstraction Layer. - Drivers de kernel (`.sys`).

## 4. System Call: a transição entre os modos

Uma aplicação normalmente chama uma API Win32. A implementação pode
chegar a uma Native API (`Nt*`) disponibilizada por `ntdll.dll`. O stub
prepara a chamada e executa a instrução `syscall`, que transfere a
execução para o ponto de entrada do kernel.

### Fluxo para uma operação como `CreateFileW`

``` text
Aplicação
   ↓
CreateFileW — API Win32
   ↓
ntdll.dll — NtCreateFile
   ↓
syscall — transição para Ring 0
   ↓
KiSystemCall64 — entrada no kernel
   ↓
implementação do serviço no kernel
   ↓
retorno para User Mode
   ↓
resultado entregue à aplicação
```

A API Win32 pode traduzir o resultado NTSTATUS para o formato de erro
Win32 esperado pela aplicação.

## 5. Registradores usados em syscalls x64

No mecanismo x64 descrito no material:

  -----------------------------------------------------------------------
  Registrador                         Uso
  ----------------------------------- -----------------------------------
  `EAX` / `RAX`                       Número do serviço (syscall number)

  `RCX`                               Primeiro argumento na convenção de
                                      entrada; é sobrescrito pela
                                      instrução `syscall`

  `RDX`                               Segundo argumento

  `R8`                                Terceiro argumento

  `R9`                                Quarto argumento

  `R10`                               Cópia do valor original de `RCX`
                                      para preservar o primeiro argumento

  Stack                               Argumentos adicionais
  -----------------------------------------------------------------------

O kernel configura o endereço de entrada da syscall no registrador
especial `MSR_LSTAR`. Em sistemas x64, a execução chega ao caminho de
entrada do kernel, associado a `KiSystemCall64`.

**Lembre-se:** a instrução `syscall` realiza a transição; ela não contém
a implementação da operação solicitada.

## 6. `ntdll.dll` e SSDT

-   **`ntdll.dll`:** camada de User Mode que fornece stubs de Native
    API. Eles preparam os argumentos, carregam o número do serviço e
    executam a instrução de transição.
-   **SSDT (System Service Descriptor Table):** estrutura usada pelo
    kernel para relacionar números de serviços às rotinas
    correspondentes.
-   **Win32k:** serviços gráficos e de interface, como os relacionados a
    `NtUser*` e `NtGdi*`, são tratados pelo subsistema gráfico do
    Windows e suas tabelas de serviço.

Os números de syscall podem variar entre versões e builds do Windows.
Portanto, não devem ser tratados como identificadores fixos universais.

## 7. Relação com EDR e monitoramento

O material diferencia duas camadas de monitoramento:

-   **Hooks em User Mode:** um EDR pode instrumentar stubs de
    `ntdll.dll` para observar ou controlar chamadas antes de chegarem ao
    kernel.
-   **Mecanismos no Kernel:** callbacks e telemetria do sistema podem
    observar eventos independentemente de um hook específico em User
    Mode.

Isso explica uma distinção importante: alterar ou evitar um hook em
`ntdll.dll` não significa deixar de ser observado pelo sistema. Uma
chamada ainda pode gerar eventos e ser monitorada por mecanismos em
outras camadas.

O material também cita *direct syscalls* e técnicas de resolução de
números de syscall como Hell's Gate, Halo's Gate e Tartarus' Gate. Para
este estudo, o ponto essencial é entender **o que essas técnicas tentam
contornar**: hooks instalados nos stubs de User Mode. Elas não eliminam,
por si só, a visibilidade de mecanismos de monitoramento no Kernel.

## 8. O que precisa ser lembrado

1.  **Ring 3 = User Mode; Ring 0 = Kernel Mode.**
2.  Aplicações não executam diretamente código privilegiado do kernel.
3.  `ntdll.dll` fornece stubs de Native API que iniciam system calls.
4.  `syscall` é a transição de User Mode para Kernel Mode em x64.
5.  `MSR_LSTAR` aponta para o endereço de entrada configurado para
    syscalls.
6.  A SSDT relaciona números de serviços às rotinas do kernel.
7.  Hooks em `ntdll.dll` atuam em User Mode; callbacks e telemetria do
    Kernel são mecanismos diferentes.
8.  Evitar um hook de User Mode não significa evitar todo monitoramento.

## 9. Fixação

1.  Qual é a diferença entre User Mode e Kernel Mode?
2.  Em quais Rings o Windows executa aplicações e o kernel?
3.  Qual é o papel da `ntdll.dll` no caminho de uma system call?
4.  O que a instrução `syscall` faz?
5.  Qual é a função geral da SSDT?
6.  Por que evitar um hook em `ntdll.dll` não garante invisibilidade
    perante um EDR?

## 10. Exercício prático

Abra um processo Windows no WinDbg e observe os módulos `ntdll.dll` e
`ntoskrnl.exe`. Identifique uma Native API `Nt*` exportada pela
`ntdll.dll` e acompanhe, conceitualmente, a diferença entre o stub em
User Mode e a rotina correspondente no caminho do Kernel.

**Objetivo:** conseguir explicar, sem consultar o material, o caminho
Aplicação → API Win32 → `ntdll.dll` → syscall → Kernel → retorno.
