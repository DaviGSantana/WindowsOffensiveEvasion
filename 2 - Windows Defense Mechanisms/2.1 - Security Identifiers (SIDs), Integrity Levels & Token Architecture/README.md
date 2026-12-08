# SIDs, Integrity Levels, MIC e Token Architecture

## 1. Visão geral

O Windows usa **SIDs**, **Access Tokens**, **Integrity Levels** e
**Privileges** para identificar quem está executando uma operação e
decidir o que essa entidade pode fazer.

Guarde a relação:

-   **SID:** identifica uma conta, grupo ou principal de segurança.
-   **Access Token:** representa o contexto de segurança de um processo
    ou thread.
-   **Integrity Level (IL):** indica o nível de integridade do processo.
-   **Privilege:** concede um direito especial ao token.

## 2. SID --- Security Identifier

Um SID é um identificador binário de tamanho variável usado para
identificar usuários, grupos, computadores e serviços.

Formato:

``` text
S-R-I-SA1-SA2-SA3-...
```

-   `S`: prefixo do SID.
-   `R`: revisão --- normalmente `1`.
-   `I`: Identifier Authority.
-   `SA`: subautoridades que completam o identificador.

SIDs importantes:

  SID              Identidade
  ---------------- ----------------------------
  `S-1-5-18`       `NT AUTHORITY\SYSTEM`
  `S-1-5-19`       `LOCAL SERVICE`
  `S-1-5-20`       `NETWORK SERVICE`
  `S-1-5-32-544`   Grupo local Administrators
  `S-1-5-32-545`   Grupo local Users
  `S-1-1-0`        Everyone
  `S-1-5-11`       Authenticated Users

**Essencial:** nomes de contas podem mudar; o SID é o identificador
usado pelo mecanismo de segurança.

## 3. Access Token --- contexto de segurança

Um Access Token é um objeto do Kernel que representa o contexto de
segurança de um processo ou thread. O Kernel consulta esse token durante
verificações de acesso.

Campos que vale conhecer:

  Campo                O que representa
  -------------------- ----------------------------------------------
  `UserSid`            SID do usuário
  `Groups`             SIDs dos grupos e seus atributos
  `Privileges`         Privilégios disponíveis no token
  `DefaultDacl`        DACL padrão para objetos criados com o token
  `TokenType`          `TokenPrimary` ou `TokenImpersonation`
  `IntegrityLevel`     SID que representa o nível de integridade
  `TokenId`            Identificador único do token
  `AuthenticationId`   Identificador da sessão de logon

### TokenPrimary vs. TokenImpersonation

-   **Primary Token:** associado ao processo e representa seu contexto
    de segurança principal.
-   **Impersonation Token:** pode ser associado a uma thread para que
    ela represente temporariamente outro principal de segurança.

Níveis de impersonation:

-   `SecurityAnonymous`: o servidor não identifica o cliente.
-   `SecurityIdentification`: identifica o cliente, mas não o impersona.
-   `SecurityImpersonation`: permite impersonation local.
-   `SecurityDelegation`: permite impersonation através da rede.

**Essencial:** em uma verificação de acesso, o Kernel considera o token
efetivo da thread. Se houver token de impersonation, ele é usado; caso
contrário, usa o primary token do processo.

## 4. Integrity Levels e MIC

O **Mandatory Integrity Control (MIC)** adiciona uma camada de controle
além das permissões discricionárias da DACL.

O processo possui um Integrity Level no token. Objetos protegidos também
podem possuir uma Mandatory Integrity Label.

  Nível       SID                   Valor
  ----------- ---------------- ----------
  Untrusted   `S-1-16-0`         `0x0000`
  Low         `S-1-16-4096`      `0x1000`
  Medium      `S-1-16-8192`      `0x2000`
  High        `S-1-16-12288`     `0x3000`
  System      `S-1-16-16384`     `0x4000`
  Protected   `S-1-16-20480`     `0x5000`

### Regra mais importante: No-Write-Up

Um processo de integridade inferior não pode, por padrão, escrever em um
objeto de integridade superior.

Exemplo:

-   Processo em **Medium IL**.
-   Objeto em **High IL**.
-   Mesmo que a DACL conceda permissões amplas, o MIC pode bloquear a
    escrita.

O material também lista as políticas `No-Read-Up` e `No-Execute-Up`. A
regra que merece maior atenção é `No-Write-Up`.

**Memorize:** DACL e MIC são verificações diferentes. Ter permissão na
DACL não significa que o MIC permitirá a operação.

## 5. UAC e Integrity Levels

O UAC fornece a administradores dois tokens relacionados:

-   **Filtered token:** normalmente usado nas atividades comuns, com
    Medium IL e privilégios administrativos filtrados.
-   **Full token:** usado quando o processo é elevado, normalmente com
    High IL e o conjunto completo de direitos administrativos.

Quando a elevação é autorizada, o Windows inicia o processo com o token
elevado.

**Essencial:** pertencer ao grupo Administrators não significa que todo
processo do usuário esteja executando elevado.

## 6. Privileges

Privileges são direitos especiais presentes no token. Eles são
diferentes das permissões concedidas por uma DACL.

Um privilégio pode estar:

-   **Disabled:** presente, mas desativado.
-   **Enabled:** habilitado.
-   **Enabled by default:** habilitado por padrão no token.

O material destaca `AdjustTokenPrivileges` como a API usada para ajustar
o estado de privilégios existentes no token. A chamada não concede um
privilégio que o token não possui.

Privilégios importantes para reconhecer:

  -----------------------------------------------------------------------
  Privilégio                          Relevância
  ----------------------------------- -----------------------------------
  `SeDebugPrivilege`                  Permite operações de depuração e
                                      acesso a processos que normalmente
                                      seriam restritos

  `SeImpersonatePrivilege`            Permite impersonar tokens em
                                      condições autorizadas

  `SeAssignPrimaryTokenPrivilege`     Relacionado à atribuição de primary
                                      token a processos

  `SeBackupPrivilege`                 Permite operações de leitura com
                                      semântica de backup

  `SeRestorePrivilege`                Permite operações de escrita com
                                      semântica de restauração

  `SeLoadDriverPrivilege`             Permite carregar e descarregar
                                      drivers

  `SeTcbPrivilege`                    Direito altamente privilegiado,
                                      associado a atuar como parte do
                                      sistema operacional
  -----------------------------------------------------------------------

**Atenção:** possuir um privilégio no token e tê-lo habilitado são
coisas diferentes. Também não significa que qualquer operação será
automaticamente bem-sucedida.

## 7. Como funciona uma Access Check

De forma simplificada, o fluxo apresentado no material é:

1.  O Kernel identifica o token efetivo da thread.
2.  Verifica o Mandatory Integrity Control (MIC) do token em relação ao
    objeto.
3.  Se a verificação de integridade permitir, avalia a DACL do objeto.
4.  As ACEs da DACL são comparadas com os SIDs e direitos do token.
5.  O acesso solicitado é permitido ou negado.

### Exemplo para memorizar

Um processo Medium tenta escrever em um processo High:

-   A DACL pode conceder acesso de escrita.
-   O MIC aplica a regra No-Write-Up.
-   A operação de escrita é bloqueada pela diferença de integridade.

**Conclusão:** uma DACL permissiva, sozinha, não supera uma restrição
imposta pelo MIC.

## 8. Por que isso importa em Windows Internals e análise de segurança?

Esses conceitos ajudam a entender:

-   Por que um processo consegue abrir alguns processos e outros não.
-   Por que um processo Medium não consegue realizar certas operações em
    um processo High.
-   Como impersonation altera o contexto de segurança efetivo de uma
    thread.
-   Por que privilégios como `SeDebugPrivilege` e
    `SeImpersonatePrivilege` merecem atenção.
-   Como investigar elevação de privilégio e atividades envolvendo
    tokens.

Do ponto de vista de detecção, o material destaca eventos como ajuste de
privilégios, duplicação de tokens, impersonation e criação de processos
com outro contexto de segurança.

## 9. O que você precisa saber de cabeça

1.  **SID identifica** um usuário, grupo ou principal de segurança.
2.  **Access Token representa** o contexto de segurança.
3.  Todo processo possui um **Primary Token**; uma thread pode ter um
    **Impersonation Token**.
4.  O token efetivo da thread é usado na verificação de acesso.
5.  **MIC controla o fluxo entre níveis de integridade**; a regra
    central é No-Write-Up.
6.  **DACL e MIC são mecanismos diferentes**: uma DACL permissiva não
    elimina uma restrição do MIC.
7.  **Privileges são direitos especiais do token**, distintos das
    permissões da DACL.
8.  Um privilégio pode estar presente, mas desabilitado.
9.  Administrador não significa que todo processo esteja elevado: o UAC
    utiliza tokens filtrados e elevados.

## 10. Fixação

1.  Qual é a diferença entre SID e Access Token?
2.  Qual é a diferença entre `TokenPrimary` e `TokenImpersonation`?
3.  Por que um processo Medium pode ser impedido de escrever em um
    objeto High mesmo quando a DACL concede acesso?
4.  Qual é a diferença entre um privilégio Disabled e Enabled?
5.  Qual é a função de `SeDebugPrivilege` e `SeImpersonatePrivilege`?
6.  Durante uma Access Check, qual token é considerado quando a thread
    está impersonando?

## 11. Exercício prático

Em uma máquina Windows de laboratório, use ferramentas como Process
Explorer ou WinDbg para inspecionar um processo seu:

1.  Identifique o usuário/SID associado ao processo.
2.  Consulte o tipo de token e o Integrity Level.
3.  Observe os grupos e privilégios presentes no token.
4.  Compare um processo comum (Medium) com um processo elevado (High).
5.  Explique por que a diferença de Integrity Level pode impedir uma
    operação mesmo quando há permissões na DACL.

**Objetivo:** conseguir explicar, sem consultar o material, como SID,
token, MIC, DACL e privileges participam de uma decisão de acesso.
