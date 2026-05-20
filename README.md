# Privacy Inspector (Firefox WebExtension)

Extensão para Firefox que detecta e apresenta vetores comuns de rastreamento/violação de privacidade durante a navegação.

## O que a extensão mostra (ao clicar no ícone)

- **Conexões a domínios de terceira parte**: lista domínios externos contatados
- **Cookies** no carregamento da página:
- **Armazenamento no cliente**:
  - `localStorage` e `sessionStorage`
  - **IndexedDB**
- **Browser fingerprinting**
- **Cookie Syncing**
- **Possível hijacking**:
  - scripts externos suspeitos por padrões de URL
  - redirecionamentos em contextos sensíveis (script/iframe)

## Privacy Score

O score começa em **100** e vai diminuindo:

- **-2 pontos por domínio de terceira parte** (máx. -30)
- **-2 pontos por cookie de terceira parte** (máx. -25)
- **-3 pontos por chamada de fingerprinting** (máx. -30)
- **-1 ponto por item de Storage/IndexedDB** (máx. -10)
- **-2 pontos por redirecionamento** (máx. -10)
- **-5 pontos por sinal suspeito (script/redirect)** (máx. -20)

Notas: A (>=85), B (70–84), C (50–69), D (30–49), F (<30).

## Como abrir no Firefox
1. Abra `about:debugging#/runtime/this-firefox`.
2. Clique em **"Load Temporary Add-on…"**.
3. Selecione o arquivo `manifest.json` da pasta do projeto.
4. Navegue em um site e clique no ícone da extensão para ver o relatório.
