"""Integration tests for the postfix exporter."""

import re

from hamcrest import (
    assert_that,
    empty,
    has_item,
    has_properties,
)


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
