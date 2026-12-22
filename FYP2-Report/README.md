# PROTEGO: FYP-2 report (LaTeX)

`FYP2_Report.pdf` is the compiled report and `FYP2_Report.docx` is the same report for Microsoft Word. Everything else is the LaTeX source.

The two are separate copies: a change made in one must also be made in the other. In Word, after editing, press Ctrl+A then F9 to refresh the contents, lists, numbers and references. The diagrams in the Word file are pictures; their editable form is in `figures/`.

## Compile on Overleaf

1. Zip the contents of this folder **without `figures/screenshots/original/`** (see Screenshots). In Overleaf choose **New Project > Upload Project** and select the zip.
2. In the project menu set **Compiler** to `pdfLaTeX` and **Main document** to `main.tex`.
3. Press **Recompile**. Overleaf runs BibTeX and the repeated passes itself.

Locally: `pdflatex main`, `bibtex main`, then `pdflatex main` three times.

## Fill in before submission

Red text in the PDF marks missing information. Search the sources for `\tbp` and `\shotplaceholder`.

| What | Where |
|---|---|
| Registration numbers, email addresses, FYP ID | `projectinfo.tex` |
| Submission date on the title page | `projectinfo.tex` |
| Project type and area tick boxes (change `\boxempty` to `\boxtick`) | `projectinfo.tex` |
| Change record author and later versions | `frontmatter/03-changerecord.tex` |
| Dedication | `frontmatter/05-dedication.tex` |
| Personal acknowledgements | `frontmatter/06-acknowledgements.tex` |
| Screenshot of the administrator pages (Users, Audit Log) | `chapters/06-srs.tex`, figure `fig:shots` |
| Signatures and dates | on the printed copy |

To add a screenshot, put the image in `figures/screenshots/` and replace the `\shotplaceholder{...}{...}` line with
`\shot[0.9\linewidth]{file-name}` (this adds the thin frame). Hide user names, addresses and keys first.

## Screenshots

- `figures/screenshots/*.png`: used in the report. They were taken from the running dashboard on 22 December 2026 with the analyst account, cropped, and grey boxes were placed over laboratory addresses and names. Nothing else was edited. `request-access.jpg` is the public registration page.
- `figures/screenshots/original/`: the unmodified captures, kept as evidence. **They show private addresses and names. Do not upload them to Overleaf or share them.** `.gitignore` keeps them out of the repository.

## Files

| Path | Content |
|---|---|
| `main.tex` | Order of the parts |
| `projectinfo.tex` | Names and identifiers |
| `preamble.tex` | Packages, page layout, headings, header and footer |
| `frontmatter/` | Title page to abbreviations |
| `chapters/` | Chapters 1 to 7 and the Gantt chart |
| `figures/` | Diagrams and charts as editable TikZ/PGFPlots. `diagramstyle.tex` and `diagramstyle-colours.tex` hold the shared shapes and colours |
| `figures/img/` | Air University and PROTEGO logos |
| `references.bib` | Bibliography (IEEE style) |

## Notes

- Beyond the common packages the report uses `fontawesome5`, `pgfplots`, `placeins`, `tocloft` and `titlesec`. All are part of TeX Live, which Overleaf uses.
- The template's header text (project title), footer text (department) and page number are kept. The logo, chapter line and rules were added around them.
- The template restarts chapter numbers for the SRS and the use cases. Here numbering is continuous, so they are Chapters 6 and 7.
- Results are those recorded up to 22 December 2026. If more experiments are run, update Chapter 4, Table 4.7 (progress), the charts `figures/mttr.tex` and `figures/outcomes.tex`, the executive summary and the conclusion together.
- Differences from the proposal's reference list: the entry "Self-healing systems in cybersecurity" (Aiello and Sharif) could not be found and was replaced by Kephart and Chess (2003); the MISP paper is dated 2016; the duplicate Qwen entry was merged; the workforce gap uses the 2024 ISC2 figure.
