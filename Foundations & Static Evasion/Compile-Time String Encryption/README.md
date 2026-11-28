# Criptografia de Strings com XOR em Tempo de Compilação

## Visão Geral

Strings literais em um binário compilado ficam armazenadas em texto puro na seção `.rdata`. Rodar o comando `strings` em um executável revela imediatamente nomes de APIs, caminhos de registro, URLs e outros indicadores sensíveis.

A técnica de **criptografia de strings com XOR em tempo de compilação** move a criptografia do runtime para o momento da compilação: forçando operações XOR dentro de um construtor `constexpr` avaliado pelo compilador, apenas os bytes cifrados são gravados no binário. O texto puro nunca chega a existir em disco.

> ⚠️ **Importante:** isso é ofuscação estática, não segurança criptográfica. Um debugger ou memory scanner enxerga o texto puro em runtime, após a descriptografia. A técnica só derrota análise estática (`strings`, editores hex, assinaturas YARA por bytes, scanners estáticos de AV).

---

## Mecanismos Centrais em C++

### `constexpr`

A palavra-chave `constexpr` instrui o compilador a avaliar uma função ou construtor em tempo de compilação, em vez de em runtime. Um construtor `constexpr` chamado com uma string literal faz o **próprio compilador** executar o loop de criptografia. O resultado (o texto cifrado) é embutido no binário como uma constante. O texto puro é descartado após a compilação.

**Requisitos para avaliação `constexpr`:**

- Todos os argumentos precisam ser constantes em tempo de compilação (strings literais se qualificam)
- Todas as operações internas precisam ser compatíveis com `constexpr`
- Nenhuma construção exclusiva de runtime (alocação em heap, I/O, etc.)

### `std::index_sequence` e Expansão de Parameter Pack

`std::make_index_sequence<N>{}` gera uma sequência de inteiros em tempo de compilação: `0, 1, 2, ..., N-1`. Combinada com um template variádico e expansão de pack (`...`), o compilador consegue aplicar uma operação a todos os índices simultaneamente:

```cpp
(str[I] ^ key_for(I))...
```

Isso se expande em N expressões XOR individuais, em tempo de compilação, **sem nenhum loop em runtime** para a etapa de criptografia. O compilador processa todas elas e armazena os resultados.

---

## Estrutura da Classe — `EncryptedString<N, Key1, Key2>`

| Membro | Tipo | Descrição |
|---|---|---|
| `data` | `std::array<char, N>` | Guarda o texto cifrado em tempo de compilação; vira texto puro após o primeiro `get()`; volta a ser cifrado após a destruição |
| `decrypted` | `mutable std::atomic<bool>` | Indica se `data` está, no momento, em texto puro. `mutable` permite alteração mesmo em objetos `const` |
| `mutex` | `mutable std::mutex` | Protege a primeira descriptografia. `mutable` porque `std::mutex` não é compatível com `constexpr` |

**Parâmetros de template:**

- `N` — tamanho da string (incluindo terminador nulo), deduzido automaticamente da string literal
- `Key1` — semente da primeira chave (padrão `0x4B`)
- `Key2` — semente da segunda chave (padrão `0x7F`)

---

## Funções de Chave

### `key_for(size_t i)` — `static constexpr`

Deriva uma chave por caractere a partir do índice. Fórmula:

```
(Key1 + (char)i) XOR (Key2 - (char)(i * 3)) XOR (char)((i * i) XOR 0x5A)
```

Produz uma chave diferente para cada posição. É avaliada inteiramente em tempo de compilação. Usar uma chave por índice (em vez de uma chave estática) dificulta a quebra por análise de frequência.

### `EncryptedString(const char(&str)[N], std::index_sequence<I...>)`

Construtor de tempo de compilação. Recebe a string como referência a um array de `char` de tamanho `N` (essa assinatura só confere com strings literais, não com strings em runtime). Faz o pack expansion `(str[I] ^ key_for(I))...` para inicializar `data` com o texto cifrado já em tempo de build.

### `EncryptedString(const char(&str)[N])`

Construtor público. Delega para a sobrecarga com `index_sequence` via `std::make_index_sequence<N>{}`. É essa a sobrecarga chamada pelo código do usuário e pela macro `ENC_STR`.

### `crypt() const`

Aplica XOR com `key_for(i)` em cada byte de `data`, in-place. Como XOR é sua própria inversa, essa função tanto criptografa quanto descriptografa: chamá-la uma vez vai de cifrado → texto puro; chamá-la de novo volta de texto puro → cifrado. Usa `const_cast` para modificar `data` a partir de um método `const`.

### `get() const`

Retorna um `const char*` para a string (já descriptografada). Implementa **double-checked locking**:

1. Checagem externa: `decrypted.load()` — leitura atômica rápida, sem lock se já estiver descriptografada
2. Checagem interna: a mesma checagem, mas já com o `lock_guard` adquirido — trata a condição de corrida de duas threads passando pela checagem externa ao mesmo tempo
3. Chama `crypt()` e marca `decrypted = true`

### `~EncryptedString()`

Se `decrypted` for `true`, chama `crypt()` para recriptografar `data` antes da destruição do objeto. Isso minimiza a janela de tempo em que o texto puro existe em memória.

---

## Macro `ENC_STR(s)`

```cpp
#define ENC_STR(s) []() -> const char* { \
    static EncryptedString enc(s); \
    return enc.get(); \
}()
```

Envolve um `EncryptedString` em uma lambda autoinvocada com armazenamento `static`. O `static` é crítico: sem ele, o objeto `EncryptedString` seria destruído ao sair da lambda, deixando o `const char*` retornado como um ponteiro pendurado (*dangling pointer*). O `static` dá a ele o tempo de vida do programa inteiro.

---

## CTAD — Class Template Argument Deduction

```cpp
template<size_t N>
EncryptedString(const char(&)[N]) -> EncryptedString<N>;
```

Esse guia de dedução (recurso do C++17) permite escrever `EncryptedString enc("hello")` sem precisar especificar `<6>` explicitamente. O compilador deduz `N=6` a partir da string literal. Sem isso, seria necessário escrever `EncryptedString<6> enc("hello")`.

---

## Padrão Double-Checked Locking (DCLP)

É uma técnica clássica de concorrência para inicialização preguiçosa (*lazy initialization*):

```cpp
if (!flag.load()) {           // checagem externa -- sem lock, caminho rápido
    lock_guard lock(mutex);   // adquire o lock
    if (!flag.load()) {       // checagem interna -- trata a corrida
        initialize();
        flag.store(true);
    }
}
```

- **Por que a checagem externa:** adquirir um mutex em toda chamada de `get()` seria caro. Uma vez descriptografado, o `load()` externo retorna `true` e o mutex nunca é tocado.
- **Por que a checagem interna:** duas threads podem ler `false` na checagem externa antes que qualquer uma adquira o lock. Sem a checagem interna, ambas chamariam `crypt()` — descriptografando duas vezes e voltando ao texto cifrado por engano. A checagem interna garante que só uma thread execute a inicialização.
- **Por que `std::atomic`:** a flag `decrypted` precisa ser `std::atomic<bool>` para evitar *data races* na checagem externa. Um `bool` comum causaria comportamento indefinido ao ser lido por múltiplas threads sem sincronização.

---

## A palavra-chave `mutable`

`std::mutex` e `std::atomic<bool>` não podem ser inicializados como `constexpr`. Declará-los como membros normais impediria a classe de ter um construtor `constexpr`. A palavra-chave `mutable` permite que esses membros sejam modificados mesmo em contextos `const` — inclusive a partir de métodos `const` como `get()` e `crypt()`. É um padrão comum para "constância lógica", quando um estado interno de sincronização precisa mudar mesmo em um objeto logicamente constante.

---

## Considerações sobre Detecção

| Sinal | Descrição |
|---|---|
| **Análise com `strings`** | Nenhuma string em texto puro visível no binário. Os bytes cifrados em `.rdata` aparecem como ruído não imprimível. A principal superfície de detecção é eliminada. |
| **Scan estático de AV** | 1/35 detecções (SecureAge) no momento da publicação. Nenhuma assinatura de byte conhecida bate com a saída da string criptografada. |
| **YARA (binário não stripado)** | Símbolos RTTI como `EncryptedString`, `key_for`, `index_sequence` ficam visíveis em builds de debug. Existe regra YARA publicada que bate nesses símbolos. Remova os símbolos (*strip*) em builds de release. |
| **YARA (binário stripado)** | Pode bater no padrão de loop unroll do XOR + sequência de bytes do double-checked lock + alta entropia em `.rdata`. Mais difícil de acionar na prática. |
| **Análise dinâmica / debugger** | O texto puro fica totalmente visível em memória após `get()` ser chamado. Um breakpoint em `crypt()` revela todas as strings. **Essa técnica não derrota inspeção em runtime.** |
| **Memory scanner** | Após a descriptografia, o texto puro reside no array `data`, na heap ou na stack. Scans de memória de EDR voltados a strings conhecidas ainda funcionam em runtime. |
| **Artefatos do compilador C++17** | Instanciações de template podem deixar padrões reconhecíveis no binário. |

---

## Resumo

A criptografia de strings com XOR em tempo de compilação é uma técnica de **ofuscação estática**, não de segurança real. Ela:

- ✅ Elimina strings em texto puro visíveis por `strings`, editores hex e scanners estáticos de AV
- ✅ Dificulta assinaturas YARA baseadas em bytes, especialmente em binários stripados
- ❌ **Não protege** contra debuggers, memory scanners ou qualquer análise dinâmica — o texto puro existe em memória sempre que a string está em uso
- ⚠️ Pode deixar rastros (símbolos RTTI, padrões de loop unroll) se o binário não for stripado corretamente
