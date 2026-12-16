# 📘 3.4 — PE Entropy Dilution — Nível Iniciante

> **Objetivo:** Entender o que é **entropia** em arquivos PE, por que o Windows Defender e outros antivírus usam a entropia como **indicador de malware**, e como o malware pode **diluir** a entropia para evitar a detecção. Escrito para quem nunca ouviu falar de entropia.

---

## 🧩 1. O Conceito (com suas palavras)

**Entropia** é uma medida de **imprevisibilidade** de um conjunto de dados. Em bytes, ela vai de **0** (todos os bytes iguais, totalmente previsível) a **8** (bytes totalmente aleatórios, imprevisível).

**Por que isso importa para o malware?**
Porque **dados criptografados** (como o seu shellcode cifrado com XOR ou AES) têm entropia **próxima de 8**. O Windows Defender (e outros antivírus) usam a entropia como **indicador heurístico**: "se uma seção do PE tem entropia > 7.2, provavelmente é shellcode criptografado ou malware empacotado".

**A defesa do malware:** o malware pode **diluir** a entropia. Como? Adicionando **dados previsíveis** (zeros ou palavras) ao redor do payload criptografado. Isso **baixa a entropia média** da seção, fazendo o antivírus "pensar" que a seção é benigna.

**Analogia:** Imagine que você quer esconder uma mensagem criptografada em um caderno. Se o caderno só tem a mensagem criptografada, a entropia é alta (o antivírus desconfia). Se você **enche o caderno de palavras previsíveis** (como "oi", "tudo bem", "tchau") ao redor da mensagem, a entropia média **cai**, e o antivírus não desconfia.

---

## 🧠 2. A Lógica: Como o `CalculateEntropy` Funciona (Passo a Passo)

A entropia de Shannon é calculada em **três etapas**:

### 2.1 Etapa 1 — Frequência dos Bytes

Conte quantas vezes cada byte (`0x00` a `0xFF`) aparece no buffer.

**Exemplo:** buffer `[0x41, 0x41, 0x42, 0x42, 0x42]`
- `0x41`: aparece 2 vezes.
- `0x42`: aparece 3 vezes.
- Todos os outros: 0 vezes.

### 2.2 Etapa 2 — Probabilidade

Para cada byte, calcule a **probabilidade** de ocorrência: `p_i = freq_i / N`.

**Exemplo (N = 5):**
- `p(0x41) = 2/5 = 0.4`
- `p(0x42) = 3/5 = 0.6`

### 2.3 Etapa 3 — Cálculo

Aplique a fórmula de Shannon: `H = -Σ (p_i * log2(p_i))`.

**Exemplo:**
- `H = -(0.4 * log2(0.4) + 0.6 * log2(0.6))`
- `H = -(0.4 * -1.32 + 0.6 * -0.74)`
- `H = -(-0.53 - 0.44) = 0.97`

**Resultado:** a entropia desse buffer é `0.97` (baixa, porque os bytes são previsíveis).

**Interpretação dos valores:**
- `0.0`: todos os bytes iguais (entropia zero).
- `4.0–5.0`: distribuição estruturada (ex: texto em inglês).
- `7.5–8.0`: distribuição aleatória (ex: dados criptografados).
- `8.0`: máxima entropia possível.

---

## 💻 3. O Código: `CalculateEntropy` (Linha por Linha)

Aqui está a função `CalculateEntropy` em C++:

```cpp
#include <cmath>
#include <cstdint>
#include <array>

double CalculateEntropy(const uint8_t* data, size_t size)
{
    if (size == 0) return 0.0;

    // Etapa 1: Frequência dos bytes (array de 256 contadores)
    std::array<size_t, 256> freq{};
    for (size_t i = 0; i < size; ++i) {
        freq[data[i]]++;
    }

    // Etapa 2 e 3: Probabilidade e cálculo
    double entropy = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        if (freq[i] == 0) continue; // evita log2(0)
        double p = static_cast<double>(freq[i]) / size;
        entropy -= p * std::log2(p);
    }

    return entropy;
}
```

**O que cada linha faz:**
- `std::array<size_t, 256> freq{};` → array de 256 contadores, inicializado com zero.
- `for (size_t i = 0; i < size; ++i) freq[data[i]]++;` → conta a frequência de cada byte.
- `if (freq[i] == 0) continue;` → se o byte não apareceu, não contribui para a entropia (evita `log2(0)`).
- `double p = static_cast<double>(freq[i]) / size;` → calcula a probabilidade.
- `entropy -= p * std::log2(p);` → aplica a fórmula de Shannon (com sinal negativo).
- `return entropy;` → retorna a entropia.

---

## 🧱 4. Byte Padding vs. Word Padding (As Duas Técnicas de Diluição)

O malware pode **diluir** a entropia de duas formas:

| Técnica | O que faz | Entropia resultante |
| :--- | :--- | :--- |
| **Byte Padding** | Preenche a seção com **bytes repetidos** (ex: `0x00`). | Muito baixa (perto de 0). |
| **Word Padding** | Preenche a seção com **palavras** (ex: "abandoned", "ability"). | Intermediária (mais alta que Byte, mais baixa que criptografado). |

**Por que isso funciona?**
O antivírus calcula a entropia da seção **inteira**. Se a seção tem 1 KB de shellcode (entropia 8) + 9 KB de zeros (entropia 0), a entropia média cai para ~2.5 — e o antivírus não desconfia.

**Atenção:** uma seção **inteira** preenchida com zeros pode ser um **indicador de anomalia** (o antivírus pode ver "seção com entropia zero suspeita"). Por isso, o **Word Padding** (palavras) é mais furtivo: a entropia é intermediária (não é 0, não é 8), e as palavras parecem texto legítimo.

---

## 🔬 5. O Teste (O Que Fazer para Provar que Entendeu)

1. **Compile** o código `CalculateEntropy` (x64, Visual Studio ou MinGW).
2. **Crie três buffers de teste:**
   - Buffer A: 1024 bytes de `0x00` (entropia esperada: 0).
   - Buffer B: 1024 bytes de texto em inglês (entropia esperada: ~4.5).
   - Buffer C: 1024 bytes aleatórios (entropia esperada: ~8).
3. **Rode** `CalculateEntropy` em cada buffer e anote os valores.
4. **Compare** com os valores esperados. Se bater, você **entendeu** a entropia.

---

## ⚠️ 6. O Que Pode Dar Errado (e Como Corrigir)

- **Entropia retorna `NaN`:** você tentou `log2(0)` (byte com frequência 0). Use `if (freq[i] == 0) continue;`.
- **Entropia muito baixa para dados criptografados:** o buffer pode ser pequeno (menos de 100 bytes). A entropia é uma medida **estatística**; buffers pequenos têm entropia menos confiável.
- **O EDR vê:** a entropia é calculada **pelo antivírus**, não pelo malware. O malware só adiciona os dados de padding. O EDR vê a seção com entropia baixa (ou intermediária) e não desconfia.

---

## 📚 7. Para Ir Além (O Que Estudar Depois)

- **PE Sections:** estude como o PE é organizado em seções (`.text`, `.data`, `.rdata`, etc.) e como cada seção tem uma entropia diferente.
- **Detect It Easy (DIE):** estude como o DIE calcula a entropia das seções e identifica packers.
- **YARA:** estude como as regras YARA detectam seções com entropia alta.
- **Shellcode:** estude como o shellcode é criptografado (XOR, AES) e como isso afeta a entropia.

