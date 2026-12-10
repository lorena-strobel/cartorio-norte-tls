# Auditoria de Compilação, Conteúdo e Normalização — Relatório Final (Ficha 04)

Data da auditoria: **09/12/2026**

## 1. Síntese de Entrega

- **Documento e versão:** Relatório Técnico-Científico Final — *Servidor Web Seguro e Laboratório de Falhas Controladas: Implementação Integrada e Análise Experimental da Ficha 04* (`relatorio-cartorio-norte-ficha04.pdf`, 31 páginas físicas / 30 páginas numeradas a partir da folha de rosto).
- **Perfil aplicado e manual institucional:** ABNT NBR 10719:2015 (somente anverso, espaçamento simples, margens 3/2 cm, sem manual institucional próprio de relatório além do enunciado oficial da disciplina e orientação de sala de aula por linguagem acessível e autocontida).
- **Normas/edições verificadas em:** 09/12/2026 — NBR 10719:2015, NBR 10520:2023, NBR 6023:2025 (3ª ed.), NBR 6028:2021, NBR 6024:2012, NBR 6027:2012 e IBGE (3ª ed., 1993).
- **Ferramentas e comando executado:** `XeTeX 3.141592653-2.6-0.999997` (TeX Live 2025/Debian), `babel-brazilian`, `fontspec` (Latin Modern Roman/Sans + DejaVu Sans Mono), `tikz`, `booktabs`, `pdftoppm`, `pdfinfo`. Comando: 3 passadas consecutivas de `xelatex -interaction=nonstopmode -halt-on-error -file-line-error main.tex`.
- **Compilação:** **executada com sucesso** (código de saída `0`, zero erros fatais, zero referências cruzadas indefinidas, zero citações indefinidas, zero glifos ausentes, zero avisos de substituição de fonte).
- **Revisão bibliográfica:** conferência manual bidirecional 1:1 entre todas as chamadas autor-data (NBR 10520:2023) e a lista `REFERÊNCIAS` (NBR 6023:2025) cobrindo todas as 7 obras/normas técnicas indicadas no enunciado oficial (Aumasson 2024; Biryukov et al. 2021; Cooper et al. 2008; McKay & Cooper 2019; Mozilla 2026; Rescorla 2018; Ristić 2022).
- **Inspeção visual:** todas as 31 páginas renderizadas em PNG (110 DPI via `pdftoppm`) e inspecionadas por lotes críticos (Capa, Folha de Rosto, Resumo, Listas, Sumário, Introdução, Diagrama TikZ, Tabelas, Quadros, todas as 5 capturas reais, Declaração de IA, Considerações, Referências e Formulário de Identificação).
- **Pendências normativas/institucionais:** ambiente local não possui `texlive-lang-portuguese` (`hyph-pt`), gerando 8 `Overfull \hbox` residuais mínimos (entre `2,1 pt` e `7,7 pt` — visualmente imperceptíveis e sem vazamento de margem); nenhum erro bloqueador.
- **Estado:** **final revisado** (pronto para entrega após revisão final da dupla).
- **Arquivos entregues:** `relatorio/relatorio-cartorio-norte-ficha04.pdf`, `relatorio/main.tex`, `relatorio/configuracao.tex`, `relatorio/secoes/00-pretextuais.tex`..`06-postextuais.tex`, `relatorio/decisoes-normativas.md`, `relatorio/auditoria.md` e `relatorio/README.md`.

---

## 2. Triagem Estática, Logs e Correções Realizadas durante a Auditoria

1. **Troca de motor (`lualatex` → `xelatex`):** o `lualatex` instalado na máquina não possuía o módulo `luaotfload-main`. A compilação foi migrada para `xelatex`, que carrega nativamente fontes OpenType (`Latin Modern Roman/Sans` e `DejaVu Sans Mono`) e `babel-brazilian.tex` sem erros.
2. **Correções aplicadas após a 1ª inspeção visual:**
   - Corrigida declaração `\DeclareCaptionType{quadro}[Quadro][LISTA DE QUADROS]` e aplicada numeração sequencial ABNT (`Figura 1–6`, `Quadro 1–5`, `Tabela 1–3`, Equação `(1)`).
   - Convertidas `Tabela 1`, `Tabela 2` e `Tabela 3` para `tabularx{\textwidth}`, eliminando 100% dos estouros largos (`87 pt`, `129 pt` e `118 pt`).
   - Aumentado o espaçamento horizontal do diagrama vetorial TikZ (`Figura 1`) para eliminar sobreposição dos rótulos das setas.
   - Redimensionada e emoldurada a `Figura 5` (`falha-03-admin-revogado.png`, `0.50\textwidth`) para legibilidade proporcional.
   - Adicionado `\noindent` na Lista de Abreviaturas e Siglas e `\allowbreak` em cadeias técnicas longas (`Strict-Transport-Security`, caminhos de arquivo e nomes de scripts).
3. **Verificação de integridade factual e segurança:**
   - Todos os dados numéricos (24 combinações Argon2id → `400,0 ms`, deltas `200,485 s` / `1,460 s` / `368,048 s` da Falha 3, taxas `374.518,1` e `415.364,5` vs. `0,3 tent./s` da Falha 5, `56 B → 84 B` da Etapa 8, `Pacote 8178` da Falha 7) conferidos contra `caderno/`.
   - Zero chaves privadas, senhas ou dados pessoais reais presentes nos fontes `.tex` ou no PDF.
   - Nota de transparência: o script `auditar_projeto.py` realiza triagem estática e de logs (0 erros encontrados) e não substitui validação jurídica ou selo formal de certificação ABNT.
