# PE Entropy Dilution — Entendendo a Entropia em Executáveis PE

**Área:** Malware Development / Windows Internals / Red Team
**Material de referência:** PE Entropy Dilution — Evading Entropy-Based Detection
**Data do material original:** 21/08/2026

---

## 1. Introdução

A entropia é uma propriedade estatística utilizada para medir o grau de imprevisibilidade dos dados.

No contexto de Malware Analysis, ela pode ajudar a identificar regiões de executáveis que contenham:

- Dados criptografados.
- Payloads compactados.
- Shellcode.
- Dados aparentemente aleatórios.
- Conteúdos ofuscados.

Arquivos PE (Portable Executable) podem apresentar diferentes níveis de entropia em suas seções.

Uma região com entropia elevada pode indicar que seus dados passaram por algum processo de criptografia ou compressão.

> **Importante:** entropia elevada não significa necessariamente malware. É um indicador heurístico, não uma prova de comportamento malicioso.

---

## 2. Shannon Entropy

Shannon Entropy é uma métrica matemática utilizada para medir a imprevisibilidade de uma sequência de dados.

A fórmula é:

```
H(X) = − Σ (i=1..n) p_i · log2(p_i)
```

Onde:

- **H(X):** entropia da sequência.
- **p_i:** probabilidade de ocorrência de determinado valor.
- **log2:** logaritmo na base 2.
- **n:** quantidade de valores distintos.

Em um buffer de bytes, existem 256 valores possíveis, de `0x00` até `0xFF`.

### 2.1 Interpretação dos valores

| Entropia | Interpretação |
|----------|---------------|
| 0.0 | Todos os bytes possuem o mesmo valor |
| Baixa | Dados bastante previsíveis |
| 4.0–5.0 | Distribuição relativamente estruturada |
| 7.5–8.0 | Dados com distribuição próxima de aleatória |
| 8.0 | Máxima entropia possível para bytes |

Exemplos:

- Um buffer composto exclusivamente por `0x00` apresenta entropia 0.
- Um arquivo de texto apresenta uma distribuição de bytes mais estruturada.
- Dados criptografados frequentemente apresentam entropia próxima de 8.

### 2.2 Por que isso importa?

Ferramentas de segurança podem utilizar entropia como um dos indicadores para identificar:

- Executáveis empacotados.
- Regiões criptografadas.
- Arquivos potencialmente ofuscados.
- Seções PE incomuns.

O material apresenta aproximadamente **7.2** como referência de um possível limiar heurístico.

Esse valor não é universal: diferentes ferramentas e mecanismos de detecção podem utilizar critérios distintos.

---

## 3. CalculateEntropy()

O material apresenta uma função chamada `CalculateEntropy`, responsável por calcular a entropia de um buffer.

Seu funcionamento conceitual é dividido em três etapas:

**Etapa 1 — Frequência dos bytes**

Contabilizar quantas vezes cada valor de byte aparece na sequência. São utilizados 256 possíveis valores.

**Etapa 2 — Probabilidade**

Para cada byte encontrado, calcular sua frequência relativa:

```
p_i = freq_i / N
```

Onde:

- **freq_i:** frequência do byte.
- **N:** tamanho total do buffer.

**Etapa 3 — Cálculo**

Aplicar a fórmula de Shannon e acumular os resultados.

O retorno representa a entropia da sequência analisada.

### Aplicações em Malware Analysis

Essa métrica pode ser utilizada para:

- Comparar regiões de um executável.
- Identificar possíveis dados criptografados.
- Investigar arquivos empacotados.
- Comparar seções PE.
- Auxiliar na triagem de arquivos suspeitos.

---

## 4. PE Sections

Um arquivo PE possui uma estrutura organizada em cabeçalhos e seções.

Algumas seções conhecidas:

| Seção | Finalidade comum |
|-------|------------------|
| .text | Código executável |
| .data | Dados inicializados |
| .rdata | Dados somente leitura |
| .rsrc | Recursos |
| .reloc | Informações de relocação |

Cada seção pode apresentar características estatísticas diferentes.

Por isso, analisar somente a entropia global do executável pode esconder informações importantes.

Uma análise por seção oferece uma visão mais detalhada da distribuição dos dados.

---

## 5. Byte Padding — Conceito

O primeiro método apresentado no material utiliza dados constantes.

Um conjunto de bytes repetidos apresenta entropia muito baixa.

Exemplo conceitual:

```text
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
```

Como todos os bytes são iguais, a entropia é zero.

O material descreve uma seção PE dedicada a esse tipo de dado.

### Características

- Distribuição de bytes extremamente previsível.
- Entropia individual próxima de zero.
- Pode produzir uma seção PE estatisticamente incomum.
- Aumenta o tamanho do executável.

### Ponto importante para análise

Uma seção inteira preenchida com zeros pode ser um indicador de anomalia, especialmente quando aparece junto de outra seção com entropia muito elevada.

Não basta observar o valor numérico: é necessário analisar o contexto estrutural do PE.

---

## 6. Word Padding — Conceito

O segundo método apresentado utiliza strings textuais.

Diferentemente de uma sequência de bytes constantes, textos possuem uma distribuição mais variada e estruturada.

Exemplo:

```text
abandoned
ability
absolute
application
configuration
security
```

Textos em inglês apresentam frequências diferentes entre caracteres.

Por exemplo:

- Algumas letras aparecem com maior frequência.
- Outras são relativamente raras.
- Existem padrões linguísticos previsíveis.
- Espaços e caracteres comuns influenciam a distribuição.

Isso produz uma distribuição estatística diferente daquela encontrada em dados criptografados.

### Características

- Dados textuais estruturados.
- Distribuição de bytes não uniforme.
- Entropia geralmente inferior à de dados criptografados.
- Strings podem aparecer na seção `.rdata`.

### Relevância para Malware Analysis

A presença de muitas strings em um executável não comprova legitimidade.

É necessário investigar:

- A relação entre as strings e a finalidade declarada do programa.
- A quantidade e diversidade dos dados.
- A organização das seções.
- A presença de dados incomuns.
- A relação entre entropia e estrutura do arquivo.

---

## 7. Comparação dos conceitos

| Característica | Byte Padding | Word Padding |
|----------------|--------------|--------------|
| Natureza | Bytes constantes | Dados textuais |
| Distribuição | Extremamente concentrada | Estruturada |
| Entropia | Muito baixa | Geralmente intermediária |
| Aparência | Região de dados repetitivos | Strings |
| Análise | Pode indicar seção artificial | Exige análise contextual |

Os dois conceitos demonstram como a composição dos dados influencia a distribuição estatística de um executável.

---

## 8. Entropia Global vs. Entropia por Seção

Este é um dos conceitos mais importantes do estudo.

### Entropia global

Considera todos os bytes do arquivo em uma única análise.

Pode esconder regiões estatisticamente diferentes dentro do executável.

### Entropia por seção

Analisa individualmente as seções do PE.

Permite identificar diferenças entre regiões do arquivo.

Exemplo conceitual:

| Região | Característica |
|--------|----------------|
| .text | Código compilado |
| .rdata | Strings e constantes |
| Seção de dados suspeita | Distribuição altamente aleatória |

Uma análise individual permite identificar regiões que merecem investigação.

> **Observação:** a entropia de um buffer combinado não deve ser tratada automaticamente como a média ponderada das entropias individuais. A distribuição dos bytes de cada região também influencia o resultado.

---

## 9. Ferramentas de Análise

O material apresenta três ferramentas importantes para análise de arquivos PE.

### 9.1 Detect It Easy (DIE)

Ferramenta utilizada para identificar características de executáveis.

Pode auxiliar na investigação de:

- Packers.
- Compiladores.
- Formatos de arquivo.
- Características estruturais.
- Entropia.

### 9.2 PE-bear

Ferramenta voltada à inspeção da estrutura PE.

Permite investigar:

- DOS Header.
- NT Headers.
- File Header.
- Optional Header.
- Section Headers.
- Características das seções.

### 9.3 Sigcheck

Ferramenta da suíte Sysinternals.

Auxilia na coleta de informações sobre arquivos executáveis, incluindo propriedades relacionadas à assinatura e estrutura.

---

## 10. Detection Considerations

O material destaca alguns indicadores que podem ser relevantes para uma investigação.

### Zero-Entropy Section

Uma seção com entropia zero pode representar dados repetitivos ou preenchimento artificial.

Deve ser analisada em conjunto com as demais seções.

### Custom Section Name

Seções com nomes incomuns podem merecer atenção.

Entretanto, nomes personalizados não são necessariamente maliciosos.

### Entropy Gradient

Diferenças acentuadas de entropia entre as seções podem indicar estruturas que precisam de investigação.

### Repeated Strings

Conjuntos repetitivos de strings podem ajudar a correlacionar amostras relacionadas.

### Binary Size

O tamanho do executável também pode ser relevante durante a triagem.

Um arquivo muito grande para sua funcionalidade aparente pode justificar uma investigação adicional.

---

## 11. Aplicação em Red Team

O conhecimento de entropia é relevante para compreender como soluções de segurança realizam análise estática.

Para um profissional de Red Team, esse conhecimento permite entender:

- Como executáveis PE são organizados.
- Como a criptografia altera a distribuição dos bytes.
- Como a compressão afeta características estatísticas.
- Como mecanismos heurísticos podem identificar arquivos suspeitos.
- Como ferramentas de análise inspecionam seções.
- Como analistas investigam executáveis potencialmente empacotados.

Também é importante compreender as limitações dessa abordagem.

Entropia não é uma técnica de detecção definitiva.

Um executável legítimo pode possuir regiões de alta entropia, assim como um arquivo malicioso pode apresentar regiões de baixa entropia.

A análise precisa considerar múltiplos indicadores.

---

## 12. Principais Aprendizados

1. Shannon Entropy mede a imprevisibilidade de uma sequência de dados.
2. O valor máximo para bytes é 8 bits.
3. Dados criptografados frequentemente apresentam entropia elevada.
4. Dados constantes apresentam entropia zero.
5. Arquivos PE são divididos em seções.
6. A análise individual das seções oferece informações importantes.
7. Strings e dados binários possuem distribuições estatísticas diferentes.
8. Entropia é um indicador heurístico, não uma assinatura de malware.
9. Ferramentas como DIE e PE-bear ajudam na investigação estrutural.

---

## 13. Glossário

| Termo | Significado |
|-------|-------------|
| Shannon Entropy | Medida matemática de imprevisibilidade |
| PE | Portable Executable |
| Shellcode | Código utilizado em contextos de exploração |
| Padding | Dados adicionais inseridos em uma estrutura |
| Byte | Unidade de informação de 8 bits |
| Word Padding | Uso de dados textuais estruturados |
| Byte Padding | Uso de bytes repetitivos |
| Section | Região lógica de um arquivo PE |
| .rdata | Seção de dados somente leitura |
| AV | Antivirus |
| EDR | Endpoint Detection and Response |
| Heuristic Detection | Detecção baseada em características e comportamentos |
| Packer | Ferramenta ou mecanismo de empacotamento de executáveis |

---

## 14. Revisão Rápida

**Pergunta 1:** Qual é o valor máximo de Shannon Entropy para uma sequência de bytes?
**Resposta:** 8.0.

**Pergunta 2:** Qual é a entropia de um buffer composto exclusivamente por zeros?
**Resposta:** 0.0.

**Pergunta 3:** Por que dados criptografados frequentemente apresentam alta entropia?
**Resposta:** Porque sua distribuição de bytes tende a ser próxima de uniforme, apresentando maior imprevisibilidade estatística.

**Pergunta 4:** Qual é a diferença entre entropia global e entropia por seção?
**Resposta:** A primeira considera o arquivo inteiro; a segunda analisa regiões individuais do PE.

**Pergunta 5:** Entropia elevada comprova que um executável é malicioso?
**Resposta:** Não. É apenas um indicador que precisa ser correlacionado com outras evidências.

---

## 15. Conclusão

O estudo de PE Entropy Dilution apresenta uma aplicação interessante da estatística na análise de executáveis Windows.

O principal aprendizado não é apenas entender como a entropia pode ser alterada pela composição dos dados, mas compreender como ferramentas de segurança utilizam características estatísticas para identificar arquivos potencialmente suspeitos.

Para aprofundar o conhecimento em Windows Malware Analysis, é importante dominar:

- Portable Executable Format.
- Shannon Entropy.
- Windows Internals.
- PE Section Analysis.
- Static Malware Analysis.
- Packers e Compression.
- Detection Engineering.

**Objetivo do estudo:** compreender a relação entre distribuição de bytes, estrutura PE e mecanismos heurísticos de detecção.
