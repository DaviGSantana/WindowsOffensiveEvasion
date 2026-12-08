# Criptografia Polimórfica de Strings em Camadas

## Visão Geral

Esse sistema combina **Criptografia em Camadas em Tempo de Compilação** com **Morphing Polimórfico em Tempo de Execução** para proteger strings sensíveis (URLs, API keys, etc.) tanto contra análise estática quanto contra análise dinâmica.

A ideia central vai além do XOR simples: em vez de uma única camada de ofuscação, a string passa por **três transformações matemáticas distintas** na compilação, e depois sofre **mutações periódicas em runtime** para dificultar dumps de memória e debugging ao vivo.

---

## 1. Geração de Chaves em Tempo de Compilação

O compilador gera um conjunto único de três chaves de 8 bits (`K1`, `K2`, `K3`) **para cada string individualmente**. Isso é feito com um **Gerador Congruencial Linear (LCG — Linear Congruential Generator)**, semeado pela macro `__COUNTER__`.

```cpp
// Passos encadeados do LCG para garantir chaves únicas por ponto de chamada
static constexpr uint32_t step1 = lcg<Seed>::value; // Base para K1
static constexpr uint32_t step2 = lcg<step1>::value; // Base para K2
static constexpr uint32_t step3 = lcg<step2>::value; // Base para K3
```

**Por que isso importa:** como `__COUNTER__` incrementa a cada uso, cada chamada ao macro de criptografia no código-fonte gera uma semente diferente — logo, cada string do binário acaba com seu próprio conjunto de chaves, em vez de reutilizar as mesmas chaves em todos os pontos (o que facilitaria ataques por correlação).

---

## 2. Criptografia em Três Camadas (o "Pipeline")

Em tempo de compilação, cada caractere `c` na posição `i` passa por três camadas matemáticas distintas, aplicadas em sequência.

### Camada 1 — XOR Dinâmico

Aplica XOR com `K1`, deslocado pela posição do caractere. Isso quebra padrões repetitivos (ex: vários caracteres iguais na string original não geram o mesmo byte cifrado).

```cpp
char t = c ^ static_cast<char>(K1 + i);
```

### Camada 2 — Rotação de Bits + XOR

Usa `std::rotl` (do C++20) para rotacionar os bits para a esquerda por uma quantidade variável, e em seguida aplica XOR com `K2`.

```cpp
t = std::rotl(static_cast<uint8_t>(t), (i % 7) + 1) ^ K2;
```

A quantidade de rotação varia com `(i % 7) + 1`, ou seja, depende da posição do caractere — isso impede que um atacante simplesmente "desfaça" uma rotação fixa para todos os bytes.

### Camada 3 — Transformação Quadrática

Aplica um XOR final usando um polinômio quadrático (`i² + i`) combinado com `K3`.

```cpp
t ^= (i * i + i) ^ K3;
```

Como o termo `i² + i` cresce de forma não linear, essa camada adiciona uma dependência não trivial da posição, dificultando ainda mais ataques estatísticos (como análise de frequência) em relação a um XOR simples de camada única.

---

## 3. Descriptografia Just-In-Time (JIT)

A string permanece **cifrada no binário**. Ela só é descriptografada na RAM quando `.get()` é chamado — usando **inicialização preguiçosa (lazy initialization)**, de forma thread-safe (mesmo princípio de double-checked locking visto em esquemas de criptografia de string mais simples).

A descriptografia desfaz as três camadas **na ordem inversa** (3 → 2 → 1):

```cpp
// Revertendo as camadas (3 -> 2 -> 1)
t ^= (i * i + i) ^ K3;             // Desfaz a Camada 3
t ^= K2;                           // Desfaz o XOR da Camada 2
t = std::rotr(t, (i % 7) + 1);     // Desfaz a rotação da Camada 2
t ^= (K1 + i);                     // Desfaz a Camada 1
```

Note que `std::rotr` (rotação à direita) é o inverso exato de `std::rotl` — por isso a ordem de reversão da Camada 2 primeiro desfaz o XOR com `K2` e só depois desrotaciona.

---

## 4. Morphing Polimórfico em Runtime

Para dificultar **forense de memória** (dump de RAM), o código "muta" o estado da string durante a execução.

| Aspecto | Descrição |
|---|---|
| **Gatilho** | A cada 10 acessos à string |
| **Ação** | A string é recriptografada e imediatamente descriptografada de novo |
| **Efeito** | Reseta a "pegada" (footprint) na memória e complica o debugging ao vivo |

```cpp
void morph() const noexcept {
    uint32_t cnt = access_count.fetch_add(1u);
    if ((cnt % 10u) == 0u) {
        enc_impl(); // Recriptografa o buffer na memória
        dec_impl(); // Descriptografa de volta para texto puro
    }
}
```

**Por que isso ajuda:** se um atacante tira um snapshot da memória (dump) em momentos aleatórios, ele pode ver o buffer em um estado transitório de recriptografia, em vez de sempre encontrar o texto puro estável no mesmo endereço. Isso também atrapalha scripts de debugger que tentam ler a string de um endereço fixo de memória repetidamente ao longo da execução.

---

## 5. Limpeza de Segurança (Security Cleanup)

A classe garante que a string sensível **não permaneça em texto puro** depois que seu ciclo de vida termina.

**Destrutor:** quando o objeto sai de escopo, o destrutor chama `enc_impl()`, deixando o buffer de memória criptografado antes de ser liberado.

```cpp
~layered_encrypted_string() { 
    enc_impl(); // Deixa o buffer criptografado na RAM
}
```

Isso segue o mesmo princípio de "minimizar a janela de exposição do texto puro" visto em esquemas de criptografia de string mais simples, mas aqui reforçado pelo morphing periódico, que reduz essa janela não só na destruição, mas também durante o uso normal do objeto.

---

## Resumo

| Técnica | O que resolve | Limitação |
|---|---|---|
| **3 camadas de cifragem (XOR + rotação + quadrática)** | Dificulta análise estática (`strings`, YARA por bytes, análise de frequência) muito mais que um XOR de camada única | Ainda é ofuscação, não criptografia forte — as operações são reversíveis por quem conhece o algoritmo |
| **Chaves únicas por string via LCG + `__COUNTER__`** | Evita reuso de chave entre strings diferentes no mesmo binário | A semente do LCG e a lógica ainda estão no binário; um engenheiro reverso que entenda o algoritmo pode recalcular as chaves |
| **Descriptografia JIT (lazy, thread-safe)** | Texto puro só existe em memória quando realmente necessário | Debugger/memory scanner ainda vê o texto puro enquanto o objeto está "ativo" |
| **Morphing periódico (a cada 10 acessos)** | Dificulta dumps de memória estáticos e debugging contínuo | Não impede um breakpoint bem posicionado logo após `dec_impl()` |
| **Recriptografia no destrutor** | Minimiza janela de exposição do texto puro ao final do ciclo de vida | Não protege contra inspeção durante o tempo de vida ativo do objeto |

Assim como na versão de camada única, isso continua sendo **ofuscação em profundidade**, não uma barreira criptográfica real: o objetivo é elevar o custo e a dificuldade da análise estática e da forense de memória, não impedir a engenharia reversa por completo.
