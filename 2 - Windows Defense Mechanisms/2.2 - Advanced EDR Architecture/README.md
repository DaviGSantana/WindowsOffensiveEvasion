
# Advanced EDR Architecture — Tiers of Detection

## 1. Conceito principal

Um **EDR (Endpoint Detection and Response)** utiliza múltiplas camadas de monitoramento para identificar atividades suspeitas no Windows.

Cada camada possui uma fonte de visibilidade diferente: User Mode, Kernel Mode, sistema de arquivos, rede e nuvem.

**Ideia essencial:** contornar uma camada de detecção não significa ficar invisível para o EDR.

## 2. As 6 camadas de detecção

| Tier | Tecnologia | O que monitora |
|---|---|---|
| 1 | Userland Hooks | Chamadas de API em User Mode |
| 2 | AMSI | Conteúdo de scripts antes/durante a execução |
| 3 | Kernel Callbacks | Eventos de processos, threads, imagens e Registry |
| 4 | ETW-TI | Telemetria de segurança do Windows |
| 5 | Minifilter / WFP | Operações de arquivos e atividades de rede |
| 6 | Cloud Sensor Fusion | Correlação de eventos na nuvem |

### Tier 1 — Userland Hooks

O EDR pode injetar uma DLL nos processos e instrumentar funções de APIs, inclusive stubs da `ntdll.dll`.

**Monitora:**
- Argumentos das chamadas.
- Operações antes da transição para o Kernel.
- Comportamentos de APIs relevantes.

**Limitação:** atua em User Mode e não representa toda a visibilidade do EDR.

### Tier 2 — AMSI

**AMSI (Antimalware Scan Interface)** permite que aplicações submetam conteúdo para inspeção antimalware.

É especialmente relevante para:
- PowerShell.
- JScript.
- VBA.
- Outros conteúdos suportados por aplicações integradas.

**O que lembrar:** AMSI inspeciona conteúdo submetido pela aplicação. Não é um monitor universal de todas as operações do Windows.

### Tier 3 — Kernel Callbacks

São mecanismos de notificação disponibilizados pelo Kernel para que componentes de segurança acompanhem determinados eventos.

Principais funções:

| Callback | Finalidade |
|---|---|
| `PsSetCreateProcessNotifyRoutine` | Notificações de processos |
| `PsSetLoadImageNotifyRoutine` | Notificações de imagens carregadas |
| `PsSetCreateThreadNotifyRoutine` | Notificações de threads |
| `ObRegisterCallbacks` | Operações sobre objetos, como processos e threads |
| `CmRegisterCallback` | Operações relacionadas ao Registry |

**O que lembrar:** callbacks permitem monitoramento em Kernel Mode, independentemente de um hook específico em User Mode.

### Tier 4 — ETW-TI

**ETW (Event Tracing for Windows)** é uma infraestrutura de telemetria do Windows.

O ETW Threat Intelligence fornece eventos relevantes para soluções de segurança.

**Monitora:** determinadas operações relacionadas a processos, memória e outras atividades relevantes.

**O que lembrar:** ETW-TI é uma fonte de telemetria diferente dos hooks de API e dos callbacks.

### Tier 5 — Minifilter / WFP

Essa camada amplia o monitoramento para arquivos e rede.

**Minifilter:**
- Utiliza a infraestrutura Filter Manager.
- Observa operações do sistema de arquivos.
- Pode acompanhar operações como criação, leitura e escrita de arquivos.

**WFP (Windows Filtering Platform):**
- Infraestrutura de filtragem de rede do Windows.
- Permite inspecionar e controlar tráfego em pontos definidos da pilha de rede.
- Pode fornecer visibilidade sobre conexões e tráfego.

**O que lembrar:**
- Minifilter = arquivos.
- WFP = rede.

### Tier 6 — Cloud Sensor Fusion

Os eventos coletados nos endpoints podem ser enviados para a infraestrutura do fornecedor do EDR.

A nuvem correlaciona informações de diferentes fontes.

**Monitora:**
- Sequências de comportamento.
- Relações entre processos e eventos.
- Atividades em diferentes dispositivos.
- Indicadores de comprometimento.

**O que lembrar:** a nuvem correlaciona os sinais coletados. Ela não substitui o monitoramento local.

## 3. Como as camadas trabalham juntas

Imagine um processo que executa um script, cria outro processo, modifica um arquivo e estabelece uma conexão de rede.

| Atividade | Camadas que podem observar |
|---|---|
| Execução de script | Tier 1 e Tier 2 |
| Criação de processo | Tier 1 e Tier 3 |
| Operações de memória | Tier 1 e Tier 4 |
| Modificação de arquivo | Tier 1 e Tier 5 |
| Conexão de rede | Tier 1 e Tier 5 |
| Correlação dos eventos | Tier 6 |

As camadas podem produzir sinais complementares sobre a mesma atividade.

**Ponto importante:** a capacidade de detecção depende da implementação, configuração e telemetria disponível no produto.

## 4. Proteção do próprio EDR

O EDR também precisa proteger seus próprios componentes contra adulteração.

### PPL — Protected Process Light

Mecanismo do Windows que aplica restrições de acesso a processos protegidos.

Dificulta que processos sem o nível de proteção adequado manipulem ou terminem o agente.

### Tamper Protection

Recurso de proteção contra alterações não autorizadas em configurações e componentes de segurança.

### KDP — Kernel Data Protection

Recurso do Windows que protege determinadas regiões de memória do Kernel contra modificações não autorizadas.

**O que lembrar:** essas tecnologias dificultam a adulteração do EDR e de seus componentes.

## 5. O que você precisa saber de cabeça

1. EDR utiliza múltiplas camadas de detecção.
2. Tier 1 monitora chamadas em User Mode.
3. Tier 2 utiliza AMSI para inspeção de conteúdo submetido por aplicações.
4. Tier 3 utiliza callbacks do Kernel.
5. Tier 4 utiliza ETW-TI para telemetria.
6. Tier 5 monitora arquivos e rede por meio de Minifilter e WFP.
7. Tier 6 correlaciona eventos na nuvem.
8. Hooks em `ntdll.dll` não representam toda a capacidade de monitoramento de um EDR.
9. PPL, Tamper Protection e KDP ajudam a proteger o próprio EDR.

## 6. Fixação

1. Por que um EDR não depende somente de hooks em `ntdll.dll`?
2. Qual é a finalidade do AMSI?
3. Qual é a diferença entre Userland Hooks e Kernel Callbacks?
4. Qual é o papel do ETW-TI?
5. Qual é a diferença entre Minifilter e WFP?
6. O que significa Cloud Sensor Fusion?
7. Qual é a finalidade do PPL?

## 7. Exercício prático

Considere o seguinte cenário:

Um processo Windows:
- Executa um script PowerShell.
- Cria um processo filho.
- Modifica um arquivo.
- Estabelece uma conexão de rede.

**Sua tarefa:**

Identifique quais das seis camadas podem observar cada atividade e explique brevemente como cada uma contribui para a detecção.

**Objetivo:** compreender que um EDR trabalha com múltiplas fontes de telemetria e que evitar uma camada não significa evitar todas as outras.
