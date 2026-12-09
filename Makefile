SHELL := /bin/bash

NAME := conduit
VERSION := $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
OUT_DIR ?= dist
ZIP_FILE ?= $(OUT_DIR)/$(NAME)-$(VERSION).zip
ZIP_HEAD_FILE ?= $(OUT_DIR)/$(NAME)-$(VERSION)-head.zip

.DEFAULT_GOAL := zip
.PHONY: zip zip-head clean help

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

zip: ## Create a zip of the current working tree (respecting .gitignore)
	@set -euo pipefail; \
	mkdir -p "$$(dirname "$(ZIP_FILE)")"; \
	rm -f "$(ZIP_FILE)"; \
	out="$(ZIP_FILE)"; \
	[[ "$$out" = /* ]] || out="$(CURDIR)/$$out"; \
	stage=$$(mktemp -d); \
	trap 'rm -rf "$$stage"' EXIT; \
	root="$$stage/$(NAME)-$(VERSION)"; \
	mkdir -p "$$root"; \
	git ls-files -z --cached --others --exclude-standard \
		| while IFS= read -r -d '' f; do \
			[[ -e "$$f" || -L "$$f" ]] || continue; \
			case "$$f" in "$(OUT_DIR)"|"$(OUT_DIR)"/*|*.zip) continue ;; esac; \
			printf '%s\0' "$$f"; \
		done \
		| tar --null -T - -cf - \
		| tar -C "$$root" -xf -; \
	(cd "$$stage" && zip -q -r -y "$$out" "$(NAME)-$(VERSION)")
	@echo "Created $(ZIP_FILE) ($$(wc -c < "$(ZIP_FILE)" | tr -d ' ') bytes)"

zip-head: ## Create a clean zip from git HEAD (committed files only)
	@mkdir -p "$$(dirname "$(ZIP_HEAD_FILE)")"
	@rm -f "$(ZIP_HEAD_FILE)"
	@git archive --format=zip --prefix="$(NAME)-$(VERSION)/" -o "$(ZIP_HEAD_FILE)" HEAD
	@echo "Created $(ZIP_HEAD_FILE) ($$(wc -c < "$(ZIP_HEAD_FILE)" | tr -d ' ') bytes)"

clean: ## Remove generated archives
	@rm -rf "$(OUT_DIR)"
