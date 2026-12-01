"""Integration tests for the API service."""

import pytest
from hamcrest import (
    assert_that,
    contains_string,
    equal_to,
    has_entries,
    has_item,
    has_properties,
    starts_with,
)
from requests import HTTPError


def test_api_domains(api_session, unique):
    """The API should expose a domains API."""
    domain = unique("domain")
    api_session.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_session.put(f"/api/domains/{domain}", json={"description": "test"})
    try:
        response = api_session.get(f"/api/domains/{domain}")
    finally:
        api_session.delete(f"/api/domains/{domain}")

    assert_that(response.json(), has_entries(domain=domain, description="test"))


def test_api_mailboxes(api_session, unique):
    """The API should expose a mailboxes API."""
    local_part = unique("text")
    domain = unique("domain")
    password = unique("password")
    username = f"{local_part}@{domain}"
    api_session.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_session.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })
    api_session.put(f"/api/mailboxes/{username}", json={"name": "test"})
    try:
        response = api_session.get(f"/api/mailboxes/{username}")
    finally:
        api_session.delete(f"/api/mailboxes/{username}")
        api_session.delete(f"/api/domains/{domain}")

    assert_that(response.json(), has_entries(username=username, name="test"))


@pytest.mark.parametrize("uri, allowed", [
    ("/Microsoft-Server-ActiveSync", False),
    ("/SOGo/dav/", True),
])
def test_api_sogo_auth_service_access(api_session, unique, uri, allowed):
    """sogo-auth should refuse a service whose access flag is off."""
    local_part = unique("text")
    domain = unique("domain")
    password = unique("password")
    username = f"{local_part}@{domain}"
    api_session.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_session.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
        "eas_access": False,
    })
    try:
        details = api_session.get(f"/api/mailboxes/{username}").json()
        if allowed:
            response = api_session.get("/sogo-auth", auth=(username, password), headers={"X-Original-URI": uri})
            assert_that(response.headers, has_entries({"X-User": username}))
        else:
            with pytest.raises(HTTPError) as error:
                api_session.get("/sogo-auth", auth=(username, password), headers={"X-Original-URI": uri})
            assert_that(error.value.response, has_properties(status_code=401))
    finally:
        api_session.delete(f"/api/mailboxes/{username}")
        api_session.delete(f"/api/domains/{domain}")

    assert_that(details, has_entries(eas_access=False, dav_access=True))


def test_api_aliases(api_session, unique):
    """The API should expose an aliases API."""
    domain = unique("domain")
    address = unique("email", domain=domain)
    api_session.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    response = api_session.post("/api/aliases", json={
        "address": address,
        "goto_null": True,
    })
    api_session.put(f"/api/aliases/{address}", json={"private_comment": "test"})
    try:
        response = api_session.get(f"/api/aliases/{address}")
    finally:
        api_session.delete(f"/api/aliases/{address}")
        api_session.delete(f"/api/domains/{domain}")

    assert_that(response.json(), has_entries(address=address, private_comment="test"))


def test_api_dkim(api_session, unique):
    """The API should expose a DKIM API."""
    unique("text")
    domain = unique("domain")
    api_session.post("/api/dkim", json={
        "domain": domain,
    })
    try:
        response = api_session.get(f"/api/dkim/{domain}")
    finally:
        api_session.delete(f"/api/dkim/{domain}")

    assert_that(response.json(), has_entries(dkim_selector="dkim", dkim_txt=starts_with("v=DKIM")))


def test_api_password_policy(api_session, unique):
    """The API should expose a DKIM API."""
    response = api_session.put("/api/password_policy", json={
        "length": 1,
    })
    assert_that(response.json(), has_entries(length=1))

    api_session.delete("/api/password_policy")
    response = api_session.get("/api/password_policy")
    assert_that(response.json(), has_entries(length=8))


def test_rspamd_settings(api_session):
    """The API should expose settings for Rspamd."""
    response = api_session.get("/rspamd/settings")
    assert_that(response.text, contains_string("monit"))


def test_rspamd_aliasexp(api_session, unique):
    """The API should expand aliases for Rspamd."""
    domain = unique("domain")
    api_session.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })

    local_part, password = unique("text"), unique("password")
    mailbox = f"{local_part}@{domain}"
    api_session.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })

    alias = unique("email", domain=domain)
    api_session.post("/api/aliases", json={
        "address": alias,
        "goto": mailbox,
    })

    response = api_session.get("/rspamd/aliasexp", headers={"Rcpt": alias})
    assert_that(response.text, equal_to(mailbox))


def test_api_metrics(api_exporter):
    """The API should expose metrics."""
    metrics = api_exporter.get_metrics()

    assert_that(metrics, has_item(has_properties(name="http_requests")))
