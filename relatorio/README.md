# Relatório Final em LaTeX (ABNT NBR 10719:2015) — Cartório Norte TLS (Ficha 04)

Projeto-fonte LaTeX e PDF compilado do relatório técnico-científico final da dupla **Lorena Strobel Campos** e **Mateus de Souza Arruda** para a disciplina de **Segurança de Sistemas de Computação (IFMT — Campus Cuiabá, Prof. Ruy de Oliveira)**.

## Perfil Normativo e Escolhas Técnicas

- **Perfil principal:** ABNT NBR 10719:2015 (*Relatório técnico e/ou científico*), somente anverso, espaçamento simples, margens 3 cm (superior/esquerda) e 2 cm (inferior/direita).
- **Normas complementares (revalidadas em 09/12/2026):** NBR 10520:2023 (citações autor-data), NBR 6023:2025 (referências), NBR 6028:2021 (resumo), NBR 6024:2012 (numeração progressiva), NBR 6027:2012 (sumário) e IBGE (1993, tabelas).
- **Cadeia LaTeX:** `XeLaTeX` (`XeTeX 3.141592653-2.6-0.999997`, TeX Live 2025/Debian), classe `report` customizada (Rota B), `fontspec` com *Latin Modern Roman/Sans* (`12 pt` corpo / `10 pt` reduzida) e *DejaVu Sans Mono*, `babel` (`brazilian`), `tikz` (diagrama vetorial da arquitetura), `booktabs` e bibliografia manual auditada em `secoes/06-postextuais.tex`.

## Compilação Reproduzível

A partir da pasta `relatorio/`:

```bash
cd relatorio
xelatex -interaction=nonstopmode -halt-on-error -file-line-error main.tex
xelatex -interaction=nonstopmode -halt-on-error -file-line-error main.tex
xelatex -interaction=nonstopmode -halt-on-error -file-line-error main.tex
cp main.pdf relatorio-cartorio-norte-ficha04.pdf
```

*(As imagens reais referenciadas ficam em `../caderno/img/` no repositório.)*

## Arquivos de Controle e Auditoria

- `decisoes-normativas.md`: matriz de requisitos `[N]`, recomendações `[R]`, regras institucionais `[I]` e escolhas editoriais `[E]`.
- `auditoria.md`: resultado da triagem estática (`auditar_projeto.py`), logs do `lualatex`, conferência bibliográfica e inspeção visual página por página.
