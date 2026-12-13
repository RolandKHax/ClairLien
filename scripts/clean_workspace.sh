#!/usr/bin/env bash
# Supprime les fichiers de travail régénérables : caches, sorties LaTeX
# intermédiaires, paquets téléchargés. À lancer avant d'archiver le projet.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Avant : $(du -sh . | cut -f1)"

rm -rf .pytest_cache .cache/pip .cache/Tectonic .cache/matplotlib .cache/fontconfig
find . -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
find . -maxdepth 3 \( -name "*.aux" -o -name "*.toc" -o -name "*.out" -o -name "*.log" \
  -o -name "*.nav" -o -name "*.snm" -o -name "*.vrb" \) -delete 2>/dev/null || true

echo "Après : $(du -sh . | cut -f1)"
echo
echo "Reste à décider à la main :"
echo "  .cache/ms-playwright  — navigateur de capture d'écran, supprimable"
echo "     si vous ne régénérez pas les figures du rapport et du support."
echo "  data/splits/train.csv, models/*.joblib  — nécessaires au fonctionnement,"
echo "     à garder dans le dépôt."
