# The Prometheus image compose.yml pins, which Renovate bumps.
IMAGE = $(or $(shell grep -om1 'prom/prometheus:[^ ]*' ../compose.yml),$(error No prom/prometheus image in compose.yml))
PROMTOOL = docker run --rm --quiet -v $(CURDIR):/etc/prometheus:ro --entrypoint promtool $(IMAGE)

.PHONY: setup check test coverage
setup test coverage: ;

check:
	@echo "==> Validating Prometheus config and testing rules..."
	@$(PROMTOOL) check config /etc/prometheus/prometheus.yml
	@$(PROMTOOL) test rules /etc/prometheus/tests/taramail.yml
