.PHONY: setup up down logs test verify audit backup restore clean-cache

SHELL := /usr/bin/env bash

setup:
	@./scripts/setup.sh

up:
	@test -f .env || ./scripts/setup.sh
	@docker compose up -d --build
	@echo "[INFO] Esperando a que VeriNIT responda por HTTPS via Nginx..."
	@for i in $$(seq 1 30); do \
		if curl -skf https://127.0.0.1/health >/dev/null 2>&1; then \
			echo "[OK] VeriNIT activo en https://localhost (HTTP redirige 301 -> HTTPS)"; \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "[ERROR] El servicio no respondio a tiempo"; docker compose ps; exit 1

down:
	@docker compose down

logs:
	@docker compose logs -f --tail=100

test:
	@docker compose exec -T app pytest -v tests/unit/ tests/security/ -o cache_dir=/tmp/pytest_cache

verify:
	@python3 scripts/generate_rnf_report.py

audit:
	@./scripts/audit.sh

backup:
	@./scripts/backup.sh

restore:
	@./scripts/restore.sh "$(BACKUP_FILE)"

clean-cache:
	@find . -type d \( -name "__pycache__" -o -name ".pytest_cache" \) -prune -exec rm -rf {} +
	@echo "[OK] Cache local de Python y pytest limpiado."
