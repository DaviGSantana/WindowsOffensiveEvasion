# 📘 2.1 — SIDs, Integrity Levels, MIC e Token Architecture — Nível Iniciante

> **Objetivo:** Entender como o Windows decide quem pode fazer o quê. Vamos explicar SID, Access Token, Integrity Level, MIC, DACL, Privileges e como tudo isso se conecta. Escrito para quem nunca ouviu falar desses termos.

---

## 🧩 1. O Conceito (com suas palavras)

O Windows precisa saber **quem** está executando uma operação e **o que** essa entidade pode fazer. Para isso, usa quatro conceitos:

- **SID (Security Identifier):** um **número** que identifica um usuário, grupo ou serviço. É como o CPF da conta.
- **Access Token:** um **objeto** que representa o contexto de segurança de um processo ou thread. É como a "carteira de identidade" do processo.
- **Integrity Level (IL):** o **nível de integridade** do processo (baixo, médio, alto, sistema). É como o "nível de acesso" em um prédio.
- **Privilege:** um **direito especial** no token (ex: `SeDebugPrivilege`). É como uma "chave mestra" que abre portas específicas.

**Por que isso importa para você?**
Porque, para entender malware e evasão, você precisa entender **por que** um processo consegue acessar outro, **por que** um processo Medium não consegue escrever em um processo High, e **como** o malware pode **elevar privilégios** ou **impersonar** outro usuário.

**Analogia:** O SID é o **CPF**. O Access Token é a **carteira de identidade**. O Integrity Level é o **nível de acesso** (visitante, funcionário, gerente). O Privilege é a **chave mestra** (que abre portas específicas).

---

## 🧱 2. SID (Security Identifier) — O "CPF" do Windows

Um **SID** é um identificador binário de tamanho variável que identifica um usuário, grupo, computador ou serviço. O formato é:

```
S-R-I-SA1-SA2-SA3-...
```

- `S`: prefixo.
- `R`: revisão (normalmente `1`).
- `I`: Identifier Authority.
- `SA`: subautoridades.

**SIDs importantes:**

| SID | Identidade |
| :--- | :--- |
| `S-1-5-18` | `NT AUTHORITY\SYSTEM` |
| `S-1-5-19` | `LOCAL SERVICE` |
| `S-1-5-20` | `NETWORK SERVICE` |
| `S-1-5-32-544` | Grupo local `Administrators` |
| `S-1-5-32-545` | Grupo local `Users` |
| `S-1-1-0` | `Everyone` |
| `S-1-5-11` | `Authenticated Users` |

**Essencial:** nomes de contas podem mudar; o SID é o identificador usado pelo mecanismo de segurança.

---

## 🧠 3. Access Token — A "Carteira de Identidade" do Processo

Um **Access Token** é um objeto do Kernel que representa o **contexto de segurança** de um processo ou thread. O Kernel consulta esse token durante as verificações de acesso.

**Campos que vale conhecer:**

| Campo | O que representa |
| :--- | :--- |
| `UserSid` | SID do usuário. |
| `Groups` | SIDs dos grupos e seus atributos. |
| `Privileges` | Privilégios disponíveis no token. |
| `DefaultDacl` | DACL padrão para objetos criados com o token. |
| `TokenType` | `TokenPrimary` ou `TokenImpersonation`. |
| `IntegrityLevel` | SID que representa o nível de integridade. |
| `TokenId` | Identificador único do token. |
| `AuthenticationId` | Identificador da sessão de logon. |

### 3.1 TokenPrimary vs. TokenImpersonation

- **Primary Token:** associado ao **processo** e representa seu contexto de segurança principal.
- **Impersonation Token:** pode ser associado a uma **thread** para que ela represente temporariamente outro principal de segurança.

**Níveis de impersonation:**
- `SecurityAnonymous`: o servidor não identifica o cliente.
- `SecurityIdentification`: identifica o cliente, mas não o impersona.
- `SecurityImpersonation`: permite impersonation local.
- `SecurityDelegation`: permite impersonation através da rede.

**Essencial:** em uma verificação de acesso, o Kernel considera o **token efetivo da thread**. Se houver token de impersonation, ele é usado; caso contrário, usa o primary token do processo.

---

## 🔒 4. Integrity Levels e MIC — O "Nível de Acesso"

O **Mandatory Integrity Control (MIC)** adiciona uma camada de controle **além** das permissões discricionárias da DACL.

O processo possui um **Integrity Level** no token. Objetos protegidos também podem possuir uma **Mandatory Integrity Label**.

| Nível | SID | Valor |
| :--- | :--- | :--- |
| Untrusted | `S-1-16-0` | `0x0000` |
| Low | `S-1-16-4096` | `0x1000` |
| Medium | `S-1-16-8192` | `0x2000` |
| High | `S-1-16-12288` | `0x3000` |
| System | `S-1-16-16384` | `0x4000` |
| Protected | `S-1-16-20480` | `0x5000` |

### 4.1 A Regra Mais Importante: No-Write-Up

Um processo de **integridade inferior** não pode, por padrão, **escrever** em um objeto de **integridade superior**.

**Exemplo:**
- Processo em **Medium IL**.
- Objeto em **High IL**.
- Mesmo que a DACL conceda permissões amplas, o MIC pode bloquear a escrita.

**Memorize:** DACL e MIC são verificações **diferentes**. Ter permissão na DACL não significa que o MIC permitirá a operação.

---

## 🔑 5. UAC e Integrity Levels — O "Elevador"

O **UAC (User Account Control)** fornece a administradores **dois tokens** relacionados:

- **Filtered token:** normalmente usado nas atividades comuns, com **Medium IL** e privilégios administrativos filtrados.
- **Full token:** usado quando o processo é **elevado**, normalmente com **High IL** e o conjunto completo de direitos administrativos.

**Essencial:** pertencer ao grupo `Administrators` **não** significa que todo processo do usuário esteja executando elevado. O UAC usa tokens filtrados e elevados.

---

## 🛠️ 6. Privileges — As "Chaves Mestras"

**Privileges** são direitos especiais presentes no token. Eles são **diferentes** das permissões concedidas por uma DACL.

Um privilégio pode estar:
- **Disabled:** presente, mas desativado.
- **Enabled:** habilitado.
- **Enabled by default:** habilitado por padrão no token.

**`AdjustTokenPrivileges`** é a API usada para ajustar o estado de privilégios existentes no token. A chamada **não concede** um privilégio que o token não possui.

**Privilégios importantes:**

| Privilégio | Relevância |
| :--- | :--- |
| `SeDebugPrivilege` | Permite operações de depuração e acesso a processos que normalmente seriam restritos. |
| `SeImpersonatePrivilege` | Permite impersonar tokens em condições autorizadas. |
| `SeAssignPrimaryTokenPrivilege` | Relacionado à atribuição de primary token a processos. |
| `SeBackupPrivilege` | Permite operações de leitura com semântica de backup. |
| `SeRestorePrivilege` | Permite operações de escrita com semântica de restauração. |
| `SeLoadDriverPrivilege` | Permite carregar e descarregar drivers. |
| `SeTcbPrivilege` | Direito altamente privilegiado, associado a atuar como parte do sistema operacional. |

**Atenção:** possuir um privilégio no token e tê-lo **habilitado** são coisas diferentes.

---

## 🔄 7. Como Funciona uma Access Check (Passo a Passo)

O fluxo simplificado é:

1. O Kernel identifica o **token efetivo** da thread.
2. Verifica o **Mandatory Integrity Control (MIC)** do token em relação ao objeto.
3. Se a verificação de integridade permitir, avalia a **DACL** do objeto.
4. As **ACEs** da DACL são comparadas com os **SIDs** e direitos do token.
5. O acesso solicitado é **permitido** ou **negado**.

**Exemplo para memorizar:**
- Processo Medium tenta escrever em processo High.
- A DACL pode conceder acesso de escrita.
- O MIC aplica a regra **No-Write-Up**.
- A operação de escrita é **bloqueada** pela diferença de integridade.

**Conclusão:** uma DACL permissiva, sozinha, **não supera** uma restrição imposta pelo MIC.

---

## 💻 8. O Código: Lendo o Integrity Level de um Processo (Exemplo Didático)

Este código lê o **Integrity Level** do processo atual e imprime o SID correspondente.

```c
#include <windows.h>
#include <stdio.h>
#include <sddl.h>

int main() {
    // 1. Abre o token do processo atual
    HANDLE hToken;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken);

    // 2. Consulta o Integrity Level do token
    DWORD cbSize = 0;
    GetTokenInformation(hToken, TokenIntegrityLevel, NULL, 0, &cbSize);
    TOKEN_MANDATORY_LABEL* pLabel = (TOKEN_MANDATORY_LABEL*)malloc(cbSize);
    GetTokenInformation(hToken, TokenIntegrityLevel, pLabel, cbSize, &cbSize);

    // 3. Converte o SID para string
    LPSTR sidString = NULL;
    ConvertSidToStringSidA(pLabel->Label.Sid, &sidString);
    printf("Integrity Level SID: %s\n", sidString);

    // 4. Identifica o nível
    DWORD rid = *GetSidSubAuthority(pLabel->Label.Sid, *GetSidSubAuthorityCount(pLabel->Label.Sid) - 1);
    if (rid == SECURITY_MANDATORY_LOW_RID) printf("Nivel: Low\n");
    else if (rid == SECURITY_MANDATORY_MEDIUM_RID) printf("Nivel: Medium\n");
    else if (rid == SECURITY_MANDATORY_HIGH_RID) printf("Nivel: High\n");
    else if (rid == SECURITY_MANDATORY_SYSTEM_RID) printf("Nivel: System\n");
    else printf("Nivel: Desconhecido (0x%X)\n", rid);

    // 5. Libera a memória
    LocalFree(sidString);
    free(pLabel);
    CloseHandle(hToken);

    return 0;
}
```

**O que cada linha faz:**
- `OpenProcessToken` → abre o token do processo atual.
- `GetTokenInformation(..., TokenIntegrityLevel, ...)` → consulta o Integrity Level do token.
- `ConvertSidToStringSidA` → converte o SID para uma string (ex: `S-1-16-8192`).
- `GetSidSubAuthority` → obtém o RID (o último componente do SID).
- `SECURITY_MANDATORY_MEDIUM_RID` → constante que representa o nível Medium.
- `printf` → imprime o nível.

---

## 🔬 9. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código (x64, Visual Studio ou MinGW).
2. **Rode** o programa **sem** elevação (Medium IL). Anote o SID e o nível.
3. **Rode** o programa **como Administrador** (High IL). Anote o SID e o nível.
4. **Compare** os valores. O SID deve mudar (ex: `S-1-16-8192` → `S-1-16-12288`).
5. **Conclusão:** Se os valores batem, você **entendeu** o Integrity Level.

---

## ⚠️ 10. O Que Pode Dar Errado (e Como Corrigir)

- **Erro de compilação:** `TOKEN_MANDATORY_LABEL` ou `ConvertSidToStringSidA` não definidos → inclua `<windows.h>` e `<sddl.h>`.
- **`GetTokenInformation` falha:** verifique se o token tem permissão `TOKEN_QUERY`.
- **O EDR vê:** a consulta ao token é uma operação legítima. O EDR não bloqueia. O que o EDR pode ver é o **comportamento**: se o malware consulta o token e depois tenta elevar privilégios, ele correlaciona.

---

## 📚 11. Para Ir Além (O Que Estudar Depois)

- **DACL (Discretionary Access Control List):** estude como as permissões discricionárias funcionam e como o MIC as complementa.
- **Impersonation:** estude como uma thread pode impersonar outro usuário (ex: `ImpersonateLoggedOnUser`).
- **Privileges:** estude como habilitar privilégios (`AdjustTokenPrivileges`) e como o malware usa `SeDebugPrivilege` para acessar processos protegidos.
- **UAC Bypass:** estude como o malware contorna o UAC para obter um token elevado sem a aprovação do usuário.

