
# XOR Shellcode Encryption — Criptografia XOR e Descriptografia em Runtime

## 1. Objetivo

XOR é uma operação lógica utilizada para transformar bytes de um conteúdo.

No contexto de Malware Development, pode ser utilizada como uma técnica simples de ofuscação para evitar que os bytes originais fiquem imediatamente visíveis durante uma análise estática.

**Fluxo conceitual:**

1. Obter os bytes originais.
2. Aplicar XOR utilizando uma chave.
3. Armazenar os bytes transformados.
4. Recuperar os bytes originais aplicando XOR novamente com a mesma chave.

> Importante: XOR de byte único é uma forma de ofuscação, não uma criptografia forte.

## 2. Entendendo a operação XOR

XOR compara dois bits e retorna:

| A | B | Resultado |
|---|---|---|
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

Sua principal propriedade é:

`(A XOR B) XOR B = A`

Isso significa que aplicar XOR duas vezes com a mesma chave recupera o valor original.

### Exemplo em C++

```cpp
unsigned char original = 0x41;
unsigned char key = 0x0C;

unsigned char encrypted = original ^ key;
unsigned char decrypted = encrypted ^ key;
```

Resultado:

```text
Original:     0x41
Chave:        0x0C
Transformado: 0x4D
Recuperado:   0x41
```

**Memorize:** a mesma operação XOR pode transformar e recuperar os dados.

## 3. Entendendo a função XOR

```cpp
void XOR(unsigned char* data, size_t size, unsigned char key)
```

| Parâmetro | Significado |
|---|---|
| `unsigned char* data` | Ponteiro para os bytes |
| `size_t size` | Quantidade de bytes |
| `unsigned char key` | Chave XOR |

### 3.1. Transformação dos bytes

```cpp
for (size_t i = 0; i < size; i++)
    data[i] ^= key;
```

- `for`: percorre os elementos do array.
- `data[i]`: acessa o byte atual.
- `^=`: aplica XOR e armazena o resultado no próprio elemento.

O XOR é aplicado diretamente no array original. Isso é chamado de **in-place**.

### 3.2. Exibição hexadecimal

O código utiliza:

```cpp
std::hex
std::setw(2)
std::setfill('0')
static_cast<int>(data[i])
```

| Elemento | Finalidade |
|---|---|
| `std::hex` | Exibe valores em hexadecimal |
| `std::setw(2)` | Define largura mínima de dois caracteres |
| `std::setfill('0')` | Preenche com zeros à esquerda |
| `static_cast<int>()` | Converte o byte para inteiro na impressão |

Exemplo:

```text
Sem formatação: C
Com formatação: 0C
```

Isso facilita a leitura dos bytes.

## 4. O que significa sizeof(shellcode) - 1?

Considere:

```cpp
unsigned char shellcode[] = "ABC";
```

O array contém:

```text
41 42 43 00
```

O último byte `0x00` é o terminador nulo da string.

Portanto:

```cpp
sizeof(shellcode)
```

Retorna `4`.

Já:

```cpp
sizeof(shellcode) - 1
```

Retorna `3`, excluindo o terminador.

**Atenção:** isso vale para arrays inicializados como strings. Não se deve aplicar essa subtração automaticamente a arrays binários com tamanho explícito.

## 5. Seleção da chave XOR

No material, a chave utilizada é:

```cpp
unsigned char key = 12;
```

12 em hexadecimal corresponde a:

```text
0x0C
```

Pontos importantes:

- `0x00`: não transforma os dados.
- A mesma chave deve ser utilizada para recuperar os dados.
- Uma chave de um byte possui 256 possibilidades.
- XOR de byte único não oferece proteção criptográfica real.

## 6. Conceitos de memória do Windows

O material apresenta algumas APIs importantes:

| API | Conceito |
|---|---|
| `VirtualAlloc()` | Reserva e/ou confirma páginas de memória virtual |
| `VirtualProtect()` | Modifica permissões de uma região de memória |
| `VirtualFree()` | Libera memória virtual |
| `CreateThread()` | Cria uma thread |
| `WaitForSingleObject()` | Aguarda um objeto atingir determinado estado |
| `memcpy()` | Copia dados entre regiões de memória |

### Permissões de memória

| Permissão | Significado |
|---|---|
| `PAGE_READWRITE` | Leitura e escrita |
| `PAGE_EXECUTE_READ` | Leitura e execução |
| `PAGE_EXECUTE_READWRITE` | Leitura, escrita e execução |

O conceito de RW → RX representa uma mudança de permissões de memória.

Isso é relevante para compreender mecanismos de proteção, telemetria e detecção comportamental.

## 7. Detecção e análise de segurança

A ofuscação XOR pode dificultar a identificação de sequências de bytes conhecidas durante uma análise estática.

Entretanto, não elimina indicadores de comportamento suspeito.

| Indicador | O que representa |
|---|---|
| XOR | Transformação reversível dos bytes |
| Alta entropia | Distribuição de bytes potencialmente semelhante a dados aleatórios |
| VirtualAlloc | Atividade de gerenciamento de memória virtual |
| VirtualProtect | Alteração de permissões de memória |
| CreateThread | Criação de uma nova thread |
| ETW-TI | Telemetria de operações relacionadas à memória e execução |

**Limitação importante:** uma sequência de APIs não comprova, isoladamente, comportamento malicioso. A análise deve considerar contexto, argumentos, origem da memória e comportamento do processo.

## 8. O que você precisa memorizar

1. XOR é reversível quando aplicado novamente com a mesma chave.
2. `^` representa XOR em C/C++.
3. `^=` aplica XOR e armazena o resultado.
4. `unsigned char` representa um valor de 8 bits.
5. `sizeof()` retorna o tamanho de um objeto em bytes.
6. Strings possuem terminador nulo `\0`.
7. `VirtualAlloc` trabalha com memória virtual.
8. `VirtualProtect` modifica permissões de memória.
9. XOR de byte único é ofuscação, não criptografia forte.
10. A análise comportamental pode identificar atividades que a análise estática não identificou.

---

## 9. Perguntas de fixação

Tente responder sem consultar o material.

1. Qual é a principal característica que permite utilizar XOR para transformar e recuperar dados?
2. Qual a diferença entre `^` e `^=`?
3. Por que `sizeof(shellcode) - 1` é utilizado em strings?
4. Qual a finalidade de `std::setw(2)` e `std::setfill('0')`?
5. Qual a diferença entre `PAGE_READWRITE` e `PAGE_EXECUTE_READ`?
6. Por que XOR de um único byte não é considerado criptografia forte?

## 10. Exercício prático

No Visual Studio, crie um pequeno programa C++ que trabalhe exclusivamente com uma mensagem textual fictícia, sem executar payloads.

**Objetivo:** compreender a reversibilidade do XOR.

Requisitos:

- Criar uma variável `unsigned char key`.
- Criar uma string contendo `"ESTUDANDO XOR"`.
- Aplicar XOR em cada caractere.
- Exibir os valores transformados em hexadecimal.
- Aplicar XOR novamente utilizando a mesma chave.
- Exibir a mensagem recuperada.

**Resultado esperado:**

```text
Mensagem original: ESTUDANDO XOR

Bytes transformados:
...

Mensagem recuperada: ESTUDANDO XOR
```

---

**Recomendação de estudo:** antes de avançar, certifique-se de compreender bem ponteiros, arrays, manipulação de bytes e operações bitwise. Esses fundamentos serão utilizados repetidamente nos próximos assuntos de Windows Internals e Malware Development.
