ENV := .env
SUBDIRS := backend
TARGETS := setup check test coverage

-include $(ENV)

.PHONY: $(TARGETS) $(SUBDIRS)
$(TARGETS): $(SUBDIRS)
$(SUBDIRS):
	@$(MAKE) -C $@ $(MAKECMDGOALS)

NODE_MODULES := node_modules
TOUCH := node -e "import fs from 'fs'; const f=process.argv[1]; try{fs.utimesSync(f,new Date(),new Date())}catch{fs.closeSync(fs.openSync(f,'w'))}"

package-lock.json: package.json
	@echo "==> Updating lock file..."
	@npm install --package-lock-only

# Build node_modules with deps.
$(NODE_MODULES): package-lock.json
	@echo "==> Installing Node environment..."
	@npm install
	@$(TOUCH) $@

# Convenience target to build node_modules
.PHONY: setup
setup: $(NODE_MODULES)

.PHONY: check
check: $(NODE_MODULES)
	@echo "==> Linting docker compose files..."
	@npm run lint

# renovate: datasource=github-releases depName=taradix/taramatic
TARAMATIC_VERSION := v0.0.17
TARAMATIC := .bin/taramatic-$(TARAMATIC_VERSION)

$(TARAMATIC):
	@echo "==> Downloading taramatic $(TARAMATIC_VERSION)..."
	@mkdir -p .bin
	@rm -f .bin/taramatic-*
	@curl -sSfL https://github.com/taradix/taramatic/releases/download/$(TARAMATIC_VERSION)/taramatic_linux_$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz | tar -xz -C .bin taramatic
	@mv .bin/taramatic $@

# The images of the checked-out commit, which CI tagged with its SHA.
deploy undeploy: export IMAGE_TAG ?= $(shell git rev-parse HEAD)

.PHONY: deploy
deploy: $(TARAMATIC)
	@echo "==> Backing up..."
	@if [ -n "$$(docker compose ps --quiet --status running borgmatic)" ]; then \
		docker compose exec -T borgmatic borgmatic create; \
	fi
	@echo "==> Pulling images..."
	@docker compose pull --quiet
	@echo "==> Recreating changed services..."
	@$(TARAMATIC) deploy --detach --remove-orphans --wait --no-build
	@echo "==> Removing unused images older than a week..."
	@docker image prune --all --force --filter "until=168h"
	@echo "==> Deployment complete!"
	@docker compose ps

.PHONY: undeploy
undeploy:
	@echo "==> Stopping services..."
	@docker compose down
	@echo "==> Services stopped"

.PHONY: clean
clean:
	@echo "==> Cleaning ignored files..."
	@git clean -Xfd

.DEFAULT_GOAL := test
