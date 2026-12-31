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


def test_postfix_exporter_counts_submission_connects(postfix_service, postfix_exporter):
    """Connects on a submission port should count as smtpd ones, read from the log file without a Docker socket."""
    def connects():
        families = postfix_exporter.get_metrics()
        return sum(s.value for f in families for s in f.samples if s.name == "postfix_smtpd_connects_total")

    before = connects()
    with socket.create_connection((postfix_service.ip, 587), timeout=10) as sock:
        sock.recv(1024)
    retry(connects).until(greater_than(before))
