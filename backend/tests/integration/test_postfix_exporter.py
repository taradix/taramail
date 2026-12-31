"""Integration tests for the postfix exporter."""

import re
import socket

from hamcrest import (
    assert_that,
    empty,
    greater_than,
    has_item,
    has_properties,
)
from pytest_xdocker.retry import retry


def test_postfix_exporter(postfix_exporter):
    """The postfix exporter should expose postfix metrics."""
    metrics = postfix_exporter.get_metrics()

    assert_that(metrics, has_item(has_properties(name="postfix_up")))


def test_postfix_exporter_reports_the_metrics_of_the_alert_rules(postfix_exporter, request):
    """Every postfix metric the alert rules use should be one the exporter reports, so renaming one fails here."""
    rules = request.config.rootpath.parent / "prometheus" / "rules" / "taramail.yml"
    used = set(re.findall(r"\bpostfix_\w+", rules.read_text()))
    reported = {sample.name for family in postfix_exporter.get_metrics() for sample in family.samples}

    assert_that(used - reported, empty())


def test_postfix_exporter_reads_the_postfix_log(postfix_service, postfix_exporter):
    """The exporter should count the lines of the shared log file, so it needs no Docker socket."""
    def counted_lines():
        # Every parsed line lands in some counter, unsupported ones included.
        families = postfix_exporter.get_metrics()
        return sum(s.value for f in families for s in f.samples if s.name.startswith("postfix_") and s.name.endswith("_total"))

    before = counted_lines()
    with socket.create_connection((postfix_service.ip, 589), timeout=10) as sock:
        sock.recv(1024)
    retry(counted_lines).until(greater_than(before))
