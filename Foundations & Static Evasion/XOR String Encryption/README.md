# Criptografia de strings com XOR e ofuscação em tempo de execução

## 1. Conceito central

Literais de string usados em um programa C++ podem ser armazenados como texto simples em seções do executável, normalmente na `.rdata` de um binário PE. Uma análise estática — por exemplo, com a ferramenta `strings` — pode revelar nomes de APIs, caminhos de registro, URLs, nomes de DLLs e outros textos embutidos no código.

A **ofuscação por XOR** aplica uma operação bit a bit a cada byte de uma string, usando um byte como chave. O resultado é uma sequência de bytes que não mostra diretamente o texto original. Aplicando XOR novamente com a mesma chave, o conteúdo original é recuperado.

> **Importante:** XOR com uma chave de um único byte é uma técnica simples de ofuscação, não uma criptografia forte. Seu objetivo é dificultar a leitura imediata de strings em uma análise estática, não proteger dados contra um analista determinado.

Esta é uma das técnicas fundamentais de ofuscação de strings. Uma etapa posterior, como XOR em tempo de compilação, pode evitar que o texto simples seja emitido no binário durante a compilação.

---

## 2. Fundamentos da operação XOR

XOR (*Exclusive OR*, ou OU exclusivo) é uma operação bit a bit. Para cada posição:

- o resultado é `1` quando os bits são diferentes;
- o resultado é `0` quando os bits são iguais.

### Exemplo

Considere o caractere `H` e a chave `0x5A`:

```text
'H'  = 0x48 = 01001000
key  = 0x5A = 01011010
                  -------- XOR
       0x12 = 00010010  (byte ofuscado)
```

Aplicando a mesma chave novamente:

```text
0x12 = 00010010
key  = 01011010
                  -------- XOR
0x48 = 01001000 = 'H'  (valor restaurado)
```

### Propriedade de simetria

A propriedade fundamental é:

```text
(valor XOR chave) XOR chave = valor
```

Por isso, a mesma operação pode ser usada para ofuscar e restaurar os bytes. Não é necessário criar uma função diferente para cada direção.

**Aviso:** usar `0x00` como chave não altera os dados:

```cpp
byte ^ 0x00 == byte
```

Portanto, uma chave zero não produz ofuscação.

---

## 3. Função `XorEncryptDecrypt`

Uma implementação didática pode receber uma string e uma chave de um byte, produzir uma cópia e aplicar XOR a cada byte.

### Assinatura conceitual

```cpp
std::string XorEncryptDecrypt(const std::string& input, unsigned char key);
```

| Parâmetro/retorno | Descrição |
|---|---|
| `input` | String de entrada, recebida por referência constante |
| `key` | Chave XOR de um byte, diferente de zero |
| Retorno | Nova `std::string` contendo os bytes após a operação |

### Implementação

```cpp
#include <string>

std::string XorEncryptDecrypt(const std::string& input, unsigned char key)
{
    std::string output = input;

    for (char& ch : output)
    {
        ch = static_cast<char>(
            static_cast<unsigned char>(ch) ^ key
        );
    }

    return output;
}
```

### Como funciona

1. `std::string output = input;` cria uma cópia; a string original não é alterada.
2. O `for` percorre os caracteres da cópia.
3. Cada caractere é convertido para `unsigned char` antes do XOR, para tratar o dado como um byte.
4. O resultado é convertido de volta para `char` e armazenado na cópia.
5. A função retorna a nova string por valor. O compilador pode aplicar NRVO (*Named Return Value Optimization*) para evitar uma cópia desnecessária.

> Para dados binários, lembre-se de que `std::string` pode conter bytes nulos (`0x00`). Não use funções que dependam de terminador nulo para determinar o tamanho; prefira o tamanho explícito da string.

### Uso: mesma função nas duas direções

```cpp
const unsigned char key = 0x5A;

std::string plaintext = "Hello, World!";

std::string encrypted = XorEncryptDecrypt(plaintext, key);
std::string decrypted = XorEncryptDecrypt(encrypted, key);
```

- A primeira chamada aplica XOR ao texto original.
- A segunda chamada aplica XOR novamente e restaura os bytes originais.

---

## 4. Exibindo os bytes em hexadecimal

Para inspecionar o resultado da operação, é útil imprimir cada byte em hexadecimal:

```cpp
#include <cstdio>

for (unsigned char byte : encrypted)
{
    std::printf("%02X ", static_cast<unsigned int>(byte));
}
```

### Por que usar `unsigned char`?

Em muitas implementações, `char` é um tipo assinado. Um byte cujo bit mais significativo esteja definido — valores de `0x80` a `0xFF` — pode ser interpretado como negativo quando tratado como `char`.

Ao percorrer a string como `unsigned char`, cada byte é interpretado na faixa de `0` a `255`, evitando extensão de sinal indesejada na impressão.

### O que significa `%02X`?

- `%X`: imprime o valor em hexadecimal com letras maiúsculas.
- `2`: define uma largura mínima de dois caracteres.
- `0`: preenche com zeros à esquerda quando necessário.

Exemplo: `0x0A` é exibido como `0A`. Com `%02x`, as letras seriam minúsculas.

---

## 5. Limitação do XOR executado em tempo de execução

O XOR em tempo de execução, por si só, **não remove o texto simples do binário**.

Considere:

```cpp
std::string plaintext = "Hello, World!";
std::string encrypted = XorEncryptDecrypt(plaintext, 0x5A);
```

O literal `"Hello, World!"` existe no código-fonte. O compilador pode armazená-lo como texto simples no executável, por exemplo na seção `.rdata`, antes que a função XOR seja executada.

Consequentemente, uma varredura estática com `strings` ainda pode encontrar o texto original.

### Abordagem com bytes previamente ofuscados

Para evitar esse literal em texto simples no executável, os bytes devem ser ofuscados antes de serem incorporados ao código. Em tempo de execução, o programa restaura os bytes apenas quando precisa utilizá-los.

Exemplo ilustrativo:

```cpp
// Bytes previamente ofuscados.
// Não há o nome original da API como literal neste array.
unsigned char encryptedApiName[] = {
    0x12, 0x37, 0x3C, 0x3C, 0x35
    // ... bytes restantes
};

// Restauração em tempo de execução.
// O tamanho é informado explicitamente para preservar todos os bytes.
std::string apiName(
    reinterpret_cast<const char*>(encryptedApiName),
    sizeof(encryptedApiName)
);

apiName = XorEncryptDecrypt(apiName, key);

// Utilizar apiName aqui, conforme a necessidade do programa.
```

**Atenção à limpeza:** zerar `encryptedApiName` limpa o array que contém os bytes ofuscados, não a string descriptografada. Se a intenção for reduzir o tempo em que o texto simples permanece na memória, a limpeza deve considerar o buffer que recebeu o texto restaurado. Em C++, a limpeza confiável de memória exige cuidado: otimizações do compilador podem eliminar um `memset` comum, e `std::string` pode manter cópias internas ou capacidade alocada. Não trate um `memset` isolado como garantia de apagamento seguro.

O fluxo geral é:

1. Ofuscar os bytes antes de compilar o programa.
2. Incorporar ao binário somente os bytes ofuscados.
3. Restaurar os bytes em tempo de execução, próximo ao ponto de uso.
4. Evitar manter o texto restaurado na memória por mais tempo do que o necessário.

A técnica de XOR em tempo de compilação pode automatizar a geração dos bytes ofuscados durante a construção do programa.

---

## 6. Seleção da chave

| Chave | Efeito | Observação |
|---|---|---|
| `0x00` | Não altera os bytes | Nunca usar para ofuscação |
| `0xFF` | Inverte todos os bits de cada byte | Funciona, mas é um padrão simples |
| `0x5A` | XOR com um valor não zero | Adequada para demonstrações e PoCs |
| Valor não zero escolhido de forma variável | Produz bytes ofuscados diferentes conforme a chave | Não transforma XOR de um byte em criptografia forte |

### Limitação do espaço de chaves

Uma chave de um byte possui apenas 256 valores possíveis. Se a chave for conhecida como não zero, restam no máximo 255 possibilidades.

Além disso, um analista que conheça um byte do texto original pode recuperar a chave:

```text
chave = byte_ofuscado XOR byte_original
```

Esse cenário é chamado de ataque de texto conhecido (*known-plaintext attack*). Por exemplo, cabeçalhos de arquivos e prefixos conhecidos de nomes podem fornecer bytes previsíveis.

---

## 7. Considerações de detecção e análise

A ofuscação por XOR pode dificultar a identificação imediata de strings, mas também deixa padrões que podem ser investigados.

| Indicador | O que observar |
|---|---|
| Texto simples em `.rdata` | Se o literal original foi mantido no código-fonte, ele ainda pode aparecer no executável. |
| Loop de XOR | Um loop que percorre um buffer e aplica XOR a cada byte pode ser reconhecido em análise estática ou por regras de detecção. |
| Chave armazenada no binário | Uma chave constante pode ser localizada por análise estática, depuração ou inspeção hexadecimal. |
| Texto simples em memória | Depois da restauração, a string original existe na memória do processo e pode ser observada por depuração ou análise de memória. |
| Chave de um byte | O espaço de possibilidades é pequeno, permitindo testar as chaves e procurar resultados legíveis. |

### Pontos importantes para análise

- A ausência de strings legíveis no executável não significa que o programa não utilize essas strings.
- Procure rotinas que percorrem buffers e alteram cada byte.
- Observe quando e onde o conteúdo restaurado é utilizado.
- Considere tanto a análise estática do arquivo quanto a análise dinâmica da memória.
- Não classifique um programa como malicioso apenas por usar XOR: a técnica também pode aparecer em software legítimo e em desafios didáticos.

---

## 8. Resumo essencial

1. XOR com a mesma chave duas vezes restaura o byte original.
2. A chave `0x00` não altera o conteúdo.
3. XOR de um byte é ofuscação simples, não criptografia forte.
4. Ofuscar uma string literal apenas em tempo de execução não impede que o texto original seja gravado no binário.
5. Para evitar o literal em texto simples, incorpore bytes previamente ofuscados e restaure-os quando necessário.
6. Após a restauração, o texto simples pode ser encontrado na memória.
7. A chave e o padrão do loop podem ser identificados por análise estática ou dinâmica.

---

## 9. Questões de fixação

1. Por que aplicar XOR duas vezes com a mesma chave restaura o byte original?
2. O que acontece quando a chave utilizada é `0x00`?
3. Por que uma string literal pode continuar visível no executável mesmo quando o programa a ofusca em tempo de execução?
4. Qual é a vantagem de percorrer os bytes como `unsigned char` ao imprimir o resultado em hexadecimal?
5. Por que XOR com uma chave de um byte não deve ser considerado criptografia forte?
6. Em que momento a string original volta a ficar visível durante a execução?
7. Quais indicadores podem ajudar um analista a identificar uma rotina de ofuscação XOR?

## 10. Exercício prático

Crie um pequeno programa C++ que:

1. Receba uma string de teste.
2. Aplique XOR usando uma chave não zero.
3. Imprima os bytes resultantes em hexadecimal.
4. Aplique a mesma função novamente para restaurar a string.
5. Compare o resultado restaurado com a entrada original.

**Validação:** o programa deve demonstrar que a string restaurada é idêntica à original. Depois, compile o programa e inspecione o executável com uma ferramenta de busca de strings. Verifique se o literal original ainda aparece e explique o motivo.

> **Objetivo do exercício:** compreender a diferença entre ofuscação feita somente durante a execução e bytes previamente ofuscados antes da compilação.
