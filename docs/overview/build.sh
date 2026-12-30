#!/usr/bin/env bash
# Builds overview.pdf, and the figures as SVG for ../OVERVIEW.md. Needs TeX Live and pdftocairo.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
figure() {
    pdflatex -interaction=nonstopmode -halt-on-error -output-directory="$tmp" -jobname="$1" \
        "\\documentclass[border=8pt]{standalone}\\usepackage[T1]{fontenc}\\input{style}\\begin{document}\\pagecolor{white}\\input{figures/$1}\\end{document}" > "$tmp/$1.out" \
        || { tail -20 "$tmp/$1.out"; return 1; }
    pdftocairo -svg "$tmp/$1.pdf" "figures/$1.svg"
}
pids=()
for f in figures/*.tex; do figure "$(basename "$f" .tex)" & pids+=($!); done
latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir="$tmp/doc" overview.tex > "$tmp/doc.out" 2>&1 & pids+=($!)
for p in "${pids[@]}"; do wait "$p" || { grep -A5 '^!' "$tmp/doc.out" || true; exit 1; }; done
grep -E "^(Overfull|LaTeX Warning)" "$tmp/doc/overview.log" || true
cp "$tmp/doc/overview.pdf" .
