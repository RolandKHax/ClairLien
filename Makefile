# ClairLien — raccourcis d'usage courant.
# `make` seul affiche la liste.

.PHONY: aide install install-dev serve test audit captures pdf propre verifier

aide:
	@echo "make install     dépendances d'exécution"
	@echo "make install-dev dépendances de test et de capture"
	@echo "make serve       lance l'API et l'interface sur http://127.0.0.1:8000"
	@echo "make test        30 tests unitaires"
	@echo "make audit       65 contrôles d'interface (serveur démarré)"
	@echo "make captures    régénère les figures du rapport et du support"
	@echo "make pdf         recompile les trois documents"
	@echo "make typo        contrôle typographique des trois PDF (police, références)"
	@echo "make verifier    test + audit + typo, ce qu'attend l'intégration continue"
	@echo "make propre      supprime caches et sorties intermédiaires"

install:
	pip install -r requirements.txt

install-dev:
	pip install -r requirements.txt -r requirements-dev.txt
	python3 -m playwright install chromium

serve:
	python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000

test:
	python3 -m pytest tests/ -q

audit:
	python3 outils/audit_interface.py

captures:
	python3 scripts/capture_screens.py

pdf:
	cd docs/rapport && latexmk -pdf -interaction=nonstopmode RAPPORT_ClairLien.tex
	cd docs/presentation && latexmk -pdf -interaction=nonstopmode PRESENTATION_ClairLien.tex
	cd docs/presentation && latexmk -pdf -interaction=nonstopmode PRESENTATION_ClairLien_courte.tex

verifier: test audit typo

typo:
	python3 outils/verifier_pdf.py

propre:
	bash scripts/clean_workspace.sh
