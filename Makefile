SUBDIRS := backend prometheus
TARGETS := setup check test coverage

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

# renovate: datasource=github-releases depName=taradix/taracompose
TARACOMPOSE_VERSION := v0.0.57
TARACOMPOSE := .bin/taracompose-$(TARACOMPOSE_VERSION)

$(TARACOMPOSE):
	@echo "==> Downloading taracompose $(TARACOMPOSE_VERSION)..."
	@mkdir -p .bin
	@rm -f .bin/taracompose*
	@curl -sSfL https://github.com/taradix/taracompose/releases/download/$(TARACOMPOSE_VERSION)/taracompose_linux_$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz | tar -xz -C .bin taracompose
	@mv .bin/taracompose $@
	@ln -s $(notdir $@) .bin/taracompose

.PHONY: deploy
deploy: $(TARACOMPOSE)
	@$(TARACOMPOSE) up --detach --remove-orphans --wait --no-build

.PHONY: undeploy
undeploy: $(TARACOMPOSE)
	@$(TARACOMPOSE) down

.PHONY: clean
clean:
	@echo "==> Cleaning ignored files..."
	@git clean -Xfd -e '!.env'

.DEFAULT_GOAL := test
