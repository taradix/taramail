"""Unit tests for the api module."""

from base64 import b64encode
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from fastapi.testclient import TestClient
from hamcrest import (
    assert_that,
    contains_string,
    equal_to,
    greater_than,
    has_entries,
    has_item,
    has_key,
    has_length,
    not_,
    starts_with,
)

from taramail.api import (
    mask_secrets,
    printable,
)
from taramail.deps import (
    get_oidc_client,
    get_queue,
)
from taramail.models import (
    AliasModel,
    DomainModel,
    IdentityLinkModel,
    MailboxModel,
)
from taramail.netfilter import NetfilterService
from taramail.sso import (
    SESSION_COOKIE,
    STATE_COOKIE,
)


@pytest.fixture
def mailbox_username(api_app, unique):
    """Username of a new mailbox."""
    local_part, domain, password = unique("text"), unique("domain"), unique("password")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })
    return f"{local_part}@{domain}"


def sso_login(api_app, oidc_provider, sub):
    """Sign in through /sso and return the callback response."""
    url = api_app.get("/sso/login", follow_redirects=False).headers["location"]
    state = parse_qs(urlsplit(url).query)["state"][0]
    return api_app.get(
        "/sso/callback",
        params={"code": oidc_provider.login(sub, url), "state": state},
        follow_redirects=False,
    )


def test_api_domains_get(db_model, api_app):
    """Getting domains should return the list of domains."""
    domain_model = db_model(DomainModel)
    response = api_app.get("/api/domains")
    assert_that(response.json(), has_item(domain_model.domain))


def test_api_domains_post(api_app, unique):
    """Posting a domain should create the domain in the api."""
    domain = unique("domain")
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    response = api_app.get(f"/api/domains/{domain}")
    assert response.status_code == 200

    response = api_app.get(f"/api/dkim/{domain}")
    assert response.status_code == 200


def test_api_domains_put(db_model, api_app, unique):
    """Putting a domain should update it from the attributes."""
    domain = unique("domain")
    domain_model = db_model(DomainModel, domain=domain, description="old")
    api_app.put(f"/api/domains/{domain_model.domain}", json={"description": "new"})
    response = api_app.get(f"/api/domains/{domain_model.domain}")
    assert_that(response.json(), has_entries(description="new"))


def test_api_domains_delete(api_app, unique):
    """Deleting a domain should delete it from the list of domains."""
    domain = unique("domain")
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.delete(f"/api/domains/{domain}")
    response = api_app.get(f"/api/domains/{domain}")
    assert response.status_code == 404


def test_api_mailboxes_get(db_model, api_app):
    """Getting mailboxes should return the list of mailboxes."""
    mailbox_model = db_model(MailboxModel)
    response = api_app.get("/api/mailboxes")
    assert_that(response.json(), has_item(mailbox_model.username))


def test_api_mailboxes_post_reserved_domain(api_app, unique):
    """Posting a mailbox whose address is invalid, like at a reserved domain, should be refused without creating it."""
    domain, password = f"{unique('text')}.test", unique("password")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    response = api_app.post("/api/mailboxes", json={
        "local_part": "alice",
        "domain": domain,
        "password": password,
        "password2": password,
    })

    assert response.status_code == 422
    assert f"alice@{domain}" not in api_app.get("/api/mailboxes").json()


def test_api_mailboxes_post(api_app, unique):
    """Posting a mailbox should create the mailbox in the api."""
    local_part = unique("text")
    domain = unique("domain")
    password = unique("password")
    username = f"{local_part}@{domain}"
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })
    response = api_app.get(f"/api/mailboxes/{username}")
    assert response.status_code == 200


@pytest.mark.parametrize("handler", ["subject", "subfolder", "none"])
def test_api_rspamd_taghandler(handler, api_app, unique):
    """The rspamd tag handler should return the handler of the tagged recipient's mailbox."""
    local_part, domain, password = unique("text"), unique("domain"), unique("password")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
        "tagged_mail_handler": handler,
    })
    response = api_app.get("/rspamd/taghandler", headers={"Rcpt": f"{local_part}+tag@{domain}"})
    assert response.text == handler


def test_api_rspamd_taghandler_alias(api_app, unique):
    """The rspamd tag handler should return the handler of the mailbox behind a tagged alias."""
    local_part, domain, password = unique("text"), unique("domain"), unique("password")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
        "tagged_mail_handler": "subject",
    })
    alias_local_part = unique("text")
    api_app.post("/api/aliases", json={
        "address": f"{alias_local_part}@{domain}",
        "goto": f"{local_part}@{domain}",
    })
    response = api_app.get("/rspamd/taghandler", headers={"Rcpt": f"{alias_local_part}+tag@{domain}"})
    assert response.text == "subject"


def test_api_rspamd_taghandler_unknown(api_app, unique):
    """The rspamd tag handler should return none for a recipient without a mailbox."""
    domain = unique("domain")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    response = api_app.get("/rspamd/taghandler", headers={"Rcpt": f"nobody+tag@{domain}"})
    assert response.text == "none"


def test_api_aliases_get(db_model, api_app, unique):
    """Getting aliases should return the list of aliases for a domain."""
    domain = unique("domain")
    alias_model = db_model(AliasModel, domain=domain)
    response = api_app.get(f"/api/aliases?domain={domain}")
    assert_that(response.json(), has_item(alias_model.address))


def test_api_aliases_post(api_app, unique):
    """Posting an alias should create the alias in the api."""
    domain = unique("domain")
    address, goto = unique("email", domain=domain), unique("email")
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    response = api_app.post("/api/aliases", json={
        "address": address,
        "goto": goto,
    })
    response = api_app.get(f"/api/aliases/{address}")
    assert response.status_code == 200


def test_api_aliases_put(api_app, unique):
    """Putting an alias should update it from the attributes."""
    domain = unique("domain")
    address, goto = unique("email", domain=domain), unique("email")
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.post("/api/aliases", json={
        "address": address,
        "goto": goto,
    })
    api_app.put(f"/api/aliases/{address}", json={
        "internal": True,
        "active": False,
        "sogo_visible": False,
        "private_comment": "private",
        "public_comment": "public",
    })
    response = api_app.get(f"/api/aliases/{address}")
    assert_that(response.json(), has_entries(
        internal=True,
        active=False,
        sogo_visible=False,
        private_comment="private",
        public_comment="public",
    ))


def test_api_aliases_delete(api_app, unique):
    """Deleting an alias should delete it from the list of aliases."""
    domain = unique("domain")
    address, goto = unique("email", domain=domain), unique("email")
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.post("/api/aliases", json={
        "address": address,
        "goto": goto,
    })
    api_app.delete(f"/api/aliases/{address}")
    response = api_app.get(f"/api/aliases/{address}")
    assert response.status_code == 404


def test_api_get_dkim_keys(api_app, unique):
    """Getting DKIM keys should return a dict of domains and public keys."""
    domain = unique("domain")
    api_app.post("/api/dkim", json={
        "domain": domain,
    })
    response = api_app.get("/api/dkim")
    assert_that(response.json(), has_key(domain))


def test_api_get_dkim_details(api_app, unique):
    """Getting DKIM details should return a dict with the public key."""
    domain = unique("domain")
    api_app.post("/api/dkim", json={
        "domain": domain,
    })
    response = api_app.get(f"/api/dkim/{domain}")
    assert_that(response.json(), has_entries(
        pubkey=has_length(greater_than(0)),
        privkey="",
        length="2048",
        dkim_selector="dkim",
        dkim_txt=starts_with("v=DKIM1"),
    ))


def test_api_post_dkim_key(api_app, unique):
    """Posting a DKIM key should create different public keys."""
    domain1, domain2 = unique("domain"), unique("domain")
    response1 = api_app.post("/api/dkim", json={
        "domain": domain1,
    })
    response2 = api_app.post("/api/dkim", json={
        "domain": domain2,
    })
    assert_that(response1.json()["pubkey"], not_(equal_to(response2.json()["pubkey"])))


def test_api_duplicate_dkim_key(api_app, unique):
    """Duplicating a DKIM key should update the public key."""
    domain1, domain2 = unique("domain"), unique("domain")
    response1 = api_app.post("/api/dkim", json={
        "domain": domain1,
    })
    api_app.post("/api/dkim", json={
        "domain": domain2,
    })
    response2 = api_app.post("/api/dkim/duplicate", json={
        "from_domain": domain1,
        "to_domain": domain2,
    })
    assert_that(response1.json()["pubkey"], equal_to(response2.json()["pubkey"]))


def test_api_delete_dkim_key(api_app, unique):
    """Deleting a DKIM key should delete it from the list of keys."""
    domain = unique("domain")
    api_app.post("/api/dkim", json={
        "domain": domain,
    })
    api_app.delete(f"/api/dkim/{domain}")
    response = api_app.get(f"/api/dkim/{domain}")
    assert response.status_code == 404


def test_api_get_password_policy(api_app):
    """Getting the password policy should return a dict with the policy."""
    response = api_app.get("/api/password_policy")

    assert_that(response.json(), has_entries(
        length=8,
        chars=True,
        special_chars=True,
        numbers=True,
        lowerupper=True,
    ))


def test_api_put_password_policy(api_app):
    """Updating the password policy should return a dict with the updated policy."""
    api_app.get("/api/password_policy")
    response = api_app.put("/api/password_policy", json={"length": 1})

    assert_that(response.json(), has_entries(length=1))


def test_api_delete_password_policy(api_app):
    """Deleting the password policy should return a dict with the original policy."""
    api_app.put("/api/password_policy", json={"length": 1})
    api_app.delete("/api/password_policy")
    response = api_app.get("/api/password_policy")

    assert_that(response.json(), has_entries(length=8))


@pytest.mark.parametrize("original_uri", ["/SOGo/dav/", "/Microsoft-Server-ActiveSync"])
def test_sogo_auth_empty(original_uri, api_app):
    """Getting sogo auth for DAV or EAS without credentials should return empty X-headers."""
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": original_uri})
    assert_that(response.headers, has_entries({
        "X-User": "",
        "X-Auth": "",
        "X-Auth-Type": "",
    }))


def test_sogo_auth_valid(api_app, unique):
    """Getting sogo auth with valid credentials should return basic X-headers."""
    local_part = unique("text")
    domain = unique("domain")
    password = unique("password")
    username = f"{local_part}@{domain}"
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })
    response = api_app.get("/sogo-auth", auth=(username, password))
    assert_that(response.headers, has_entries({
        "X-User": username,
        "X-Auth": starts_with("Basic "),
        "X-Auth-Type": "Basic",
    }))


def test_sogo_auth_invalid(api_app, unique):
    """Getting sogo auth with invalid credentials should return 401."""
    username, password = unique("email"), unique("password")
    response = api_app.get("/sogo-auth", auth=(username, password))
    assert response.status_code == 401


def test_sogo_auth_invalid_reports_to_netfilter(api_app, unique):
    """A failed sogo auth login should be published for netfilter rule 1, with the client address."""
    queue = AsyncMock()
    api_app.app.dependency_overrides[get_queue] = lambda: queue
    username, password = unique("email"), unique("password")
    response = api_app.get("/sogo-auth", auth=(username, password), headers={"X-Real-IP": "203.0.113.7"})

    assert response.status_code == 401
    queue.publish.assert_called_once_with("F2B_CHANNEL", f"mail UI: Invalid password for {username} by 203.0.113.7")
    _channel, message = queue.publish.call_args.args
    assert NetfilterService(None, None).match(message, "F2B_CHANNEL") == (1, "203.0.113.7")


def test_sogo_auth_denied_not_reported(api_app, unique):
    """A denied sogo auth login (right password, service off) should not be counted by netfilter."""
    queue = AsyncMock()
    api_app.app.dependency_overrides[get_queue] = lambda: queue
    local_part = unique("text")
    domain = unique("domain")
    password = unique("password")
    username = f"{local_part}@{domain}"
    api_app.post("/api/domains", json={
        "domain": domain,
        "restart_sogo": False,
    })
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
        "eas_access": False,
    })
    response = api_app.get(
        "/sogo-auth",
        auth=(username, password),
        headers={"X-Original-URI": "/Microsoft-Server-ActiveSync", "X-Real-IP": "203.0.113.7"},
    )

    assert response.status_code == 401
    queue.publish.assert_not_called()


def test_sogo_auth_web_without_session(api_app):
    """Getting sogo auth for the webmail without credentials or session should return 403."""
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": "/SOGo/"})
    assert response.status_code == 403


def test_sogo_auth_web_without_sso(api_app):
    """Without single sign-on, getting sogo auth for the webmail without credentials should return empty X-headers for SOGo's login."""
    api_app.app.dependency_overrides[get_oidc_client] = lambda: None
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": "/SOGo/"})
    assert_that(response.headers, has_entries({
        "X-User": "",
        "X-Auth": "",
        "X-Auth-Type": "",
    }))


def test_sso_login_without_sso(api_app):
    """Without single sign-on, starting an SSO login should return 404."""
    api_app.app.dependency_overrides[get_oidc_client] = lambda: None
    response = api_app.get("/sso/login", follow_redirects=False)
    assert response.status_code == 404


def test_sogo_auth_session(api_app, oidc_provider, mailbox_username):
    """Getting sogo auth with an SSO session should return its mailbox with the SOGo password."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    sso_login(api_app, oidc_provider, sub)
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": "/SOGo/"})
    basic = b64encode(f"{mailbox_username}:sso-password".encode()).decode()
    assert_that(response.headers, has_entries({
        "X-User": mailbox_username,
        "X-Auth": f"Basic {basic}",
        "X-Auth-Type": "Basic",
    }))


def test_sogo_auth_unknown_session(api_app):
    """Getting sogo auth for the webmail with an unknown session should return 403."""
    api_app.cookies.set(SESSION_COOKIE, "unknown")
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": "/SOGo/"})
    assert response.status_code == 403


def test_sso_login(api_app):
    """Starting an SSO login should redirect to the provider and set the state cookie."""
    response = api_app.get("/sso/login", follow_redirects=False)
    state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
    assert response.cookies[STATE_COOKIE] == state


def test_sso_login_provider_unavailable(api_app, oidc_provider):
    """Starting an SSO login while the provider is unreachable should return 503."""
    oidc_provider.error = requests.ConnectionError("unreachable")
    response = api_app.get("/sso/login", follow_redirects=False)
    assert response.status_code == 503


def test_sso_callback_state_mismatch(api_app, oidc_provider, mailbox_username):
    """A callback whose state is not the one of the browser's cookie should return 400."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    url = api_app.get("/sso/login", follow_redirects=False).headers["location"]
    response = api_app.get("/sso/callback", params={"code": oidc_provider.login(sub, url), "state": "other"})
    assert response.status_code == 400


def test_sso_callback(api_app, oidc_provider, mailbox_username):
    """A callback of an account with a mailbox should redirect to SOGo with a session cookie."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    response = sso_login(api_app, oidc_provider, sub)
    assert response.headers["location"] == "/SOGo/"
    assert_that(response.cookies, has_key(SESSION_COOKIE))


def test_sso_callback_links_mailbox(api_app, oidc_provider, mailbox_username):
    """The first callback by verified email should link the account to the mailbox."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    sso_login(api_app, oidc_provider, sub)
    response = api_app.get(f"/api/mailboxes/{mailbox_username}")
    assert response.json()["identity_link"] == {"issuer": oidc_provider.issuer, "subject": sub}


def test_sso_callback_expired_state(api_app, oidc_provider, mailbox_username):
    """A callback whose state expired should return 400, to try again."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    url = api_app.get("/sso/login", follow_redirects=False).headers["location"]
    api_app.cookies.set(STATE_COOKIE, "expired")
    response = api_app.get("/sso/callback", params={"code": oidc_provider.login(sub, url), "state": "expired"})
    assert response.status_code == 400


def test_sso_callback_refused(api_app, oidc_provider, mailbox_username):
    """A callback of an account outside the mail groups should return 403."""
    sub = oidc_provider.add_user(groups=[], email=mailbox_username, email_verified=True)
    response = sso_login(api_app, oidc_provider, sub)
    assert response.status_code == 403


def test_sso_callback_invalid_code(api_app):
    """A callback with a code the provider does not know should return 400."""
    response = api_app.get("/sso/login", follow_redirects=False)
    state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
    response = api_app.get("/sso/callback", params={"code": "unknown", "state": state})
    assert response.status_code == 400


def test_sso_logout(api_app, oidc_provider, mailbox_username):
    """Logging out should end the SSO session."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    sso_login(api_app, oidc_provider, sub)
    api_app.get("/sso/logout", follow_redirects=False)
    response = api_app.get("/sogo-auth", headers={"X-Original-URI": "/SOGo/"})
    assert response.status_code == 403


def test_sso_logout_redirects_to_provider(api_app, oidc_provider, mailbox_username):
    """Logging out should redirect to the provider's logout, to end its session too."""
    sub = oidc_provider.add_user(groups=["mail"], email=mailbox_username, email_verified=True)
    sso_login(api_app, oidc_provider, sub)
    response = api_app.get("/sso/logout", follow_redirects=False)
    assert response.headers["location"].startswith(f"{oidc_provider.issuer}/logout?")


def test_api_mailboxes_put_identity_link(api_app, mailbox_username, unique):
    """Putting an identity_link should link the mailbox to the account."""
    link = {"issuer": "https://id.example.com", "subject": unique("text")}
    response = api_app.put(f"/api/mailboxes/{mailbox_username}", json={"identity_link": link})
    assert response.json()["identity_link"] == link


def test_api_mailboxes_put_identity_link_none(api_app, mailbox_username, unique):
    """Putting a null identity_link should unlink the mailbox."""
    link = {"issuer": "https://id.example.com", "subject": unique("text")}
    api_app.put(f"/api/mailboxes/{mailbox_username}", json={"identity_link": link})
    response = api_app.put(f"/api/mailboxes/{mailbox_username}", json={"identity_link": None})
    assert response.json()["identity_link"] is None


def test_api_mailboxes_put_identity_link_linked(api_app, mailbox_username, unique):
    """Putting the identity_link of another mailbox should return 400."""
    link = {"issuer": "https://id.example.com", "subject": unique("text")}
    api_app.put(f"/api/mailboxes/{mailbox_username}", json={"identity_link": link})
    local_part, domain, password = unique("text"), mailbox_username.split("@")[1], unique("password")
    api_app.post("/api/mailboxes", json={
        "local_part": local_part,
        "domain": domain,
        "password": password,
        "password2": password,
    })
    response = api_app.put(f"/api/mailboxes/{local_part}@{domain}", json={"identity_link": link})
    assert response.status_code == 400


def test_api_mailboxes_delete_identity_link(api_app, mailbox_username, unique, db_session):
    """Deleting a mailbox should delete its identity_link."""
    link = {"issuer": "https://id.example.com", "subject": unique("text")}
    api_app.put(f"/api/mailboxes/{mailbox_username}", json={"identity_link": link})
    api_app.delete(f"/api/mailboxes/{mailbox_username}")
    assert db_session.get(IdentityLinkModel, mailbox_username) is None


def test_api_metrics_get(api_app):
    """Getting metrics should return http requests total."""
    response = api_app.get("/metrics")
    assert_that(response.text, contains_string("http_requests"))


def test_api_relayhosts_get(api_app, unique):
    """Getting relayhosts should return the list of relayhost ids."""
    hostname = unique("text")
    response = api_app.post("/api/relayhosts", json={"hostname": hostname})
    relayhost_id = response.json()["id"]
    response = api_app.get("/api/relayhosts")
    assert_that(response.json(), has_item(relayhost_id))


def test_api_relayhosts_post(api_app, unique):
    """Posting a relayhost should create it in the api."""
    hostname = unique("text")
    response = api_app.post("/api/relayhosts", json={
        "hostname": hostname,
        "username": "user",
        "password": "pass",
    })
    assert response.status_code == 200
    relayhost_id = response.json()["id"]
    response = api_app.get(f"/api/relayhosts/{relayhost_id}")
    assert response.status_code == 200
    assert_that(response.json(), has_entries(hostname=hostname, username="user"))


def test_api_relayhosts_put(api_app, unique):
    """Putting a relayhost should update it from the attributes."""
    hostname = unique("text")
    response = api_app.post("/api/relayhosts", json={"hostname": hostname})
    relayhost_id = response.json()["id"]
    new_hostname = unique("text")
    api_app.put(f"/api/relayhosts/{relayhost_id}", json={"hostname": new_hostname})
    response = api_app.get(f"/api/relayhosts/{relayhost_id}")
    assert_that(response.json(), has_entries(hostname=new_hostname))


def test_api_relayhosts_delete(api_app, unique):
    """Deleting a relayhost should delete it from the list."""
    hostname = unique("text")
    response = api_app.post("/api/relayhosts", json={"hostname": hostname})
    relayhost_id = response.json()["id"]
    api_app.delete(f"/api/relayhosts/{relayhost_id}")
    response = api_app.get(f"/api/relayhosts/{relayhost_id}")
    assert response.status_code == 404


def test_api_transports_get(api_app, unique):
    """Getting transports should return the list of transport ids."""
    destination = unique("domain")
    response = api_app.post("/api/transports", json={
        "destination": destination,
        "nexthop": "smtp.example.com",
    })
    transport_id = response.json()["id"]
    response = api_app.get("/api/transports")
    assert_that(response.json(), has_item(transport_id))


def test_api_transports_post(api_app, unique):
    """Posting a transport should create it in the api."""
    destination = unique("domain")
    response = api_app.post("/api/transports", json={
        "destination": destination,
        "nexthop": "smtp.example.com",
        "username": "user",
        "password": "pass",
    })
    assert response.status_code == 200
    transport_id = response.json()["id"]
    response = api_app.get(f"/api/transports/{transport_id}")
    assert response.status_code == 200
    assert_that(response.json(), has_entries(destination=destination, username="user"))


def test_api_transports_put(api_app, unique):
    """Putting a transport should update it from the attributes."""
    destination = unique("domain")
    response = api_app.post("/api/transports", json={
        "destination": destination,
        "nexthop": "smtp.example.com",
    })
    transport_id = response.json()["id"]
    new_destination = unique("domain")
    api_app.put(f"/api/transports/{transport_id}", json={"destination": new_destination})
    response = api_app.get(f"/api/transports/{transport_id}")
    assert_that(response.json(), has_entries(destination=new_destination))


def test_api_transports_delete(api_app, unique):
    """Deleting a transport should delete it from the list."""
    destination = unique("domain")
    response = api_app.post("/api/transports", json={
        "destination": destination,
        "nexthop": "smtp.example.com",
    })
    transport_id = response.json()["id"]
    api_app.delete(f"/api/transports/{transport_id}")
    response = api_app.get(f"/api/transports/{transport_id}")
    assert response.status_code == 404


def oauth_token(oidc_provider, client_id="taramail-cli", **claims):
    """Access token of a new account, issued to client_id."""
    sub = oidc_provider.add_user(**claims)
    token = f"oauth-{sub}"
    oidc_provider.access_tokens[token] = sub
    oidc_provider.token_clients[token] = client_id
    return token


def test_api_without_token(api_app):
    """A request to the API without a token should return 401 with a Bearer challenge."""
    del api_app.headers["Authorization"]
    response = api_app.get("/api/domains")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize("authorization", ["Bearer wrong", "Basic dGVzdA=="])
def test_api_invalid_token(api_app, authorization):
    """A request to the API with an unknown token, or not as a Bearer, should return 401."""
    response = api_app.get("/api/domains", headers={"Authorization": authorization})
    assert response.status_code == 401


def test_api_token_not_bearer(api_app):
    """A valid token not sent as a Bearer should return 401."""
    token = api_app.headers["Authorization"].removeprefix("Bearer ")
    response = api_app.get("/api/domains", headers={"Authorization": token})
    assert response.status_code == 401


def test_api_token_without_sso(api_app):
    """An API token should authorize the API without single sign-on."""
    api_app.app.dependency_overrides[get_oidc_client] = lambda: None
    response = api_app.get("/api/domains")
    assert response.status_code == 200


def test_api_oauth_admin(api_app, oidc_provider):
    """An access token of an admin for the API client should authorize the API."""
    token = oauth_token(oidc_provider, groups=["mail", "mail-admin"])
    response = api_app.get("/api/domains", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_api_oauth_not_admin(api_app, oidc_provider):
    """An access token of an account outside the admin group should return 403."""
    token = oauth_token(oidc_provider, groups=["mail"])
    response = api_app.get("/api/domains", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403


def test_api_oauth_other_client(api_app, oidc_provider):
    """An access token of an admin issued to another client should return 401."""
    token = oauth_token(oidc_provider, client_id="other", groups=["mail-admin"])
    response = api_app.get("/api/domains", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_api_oauth_provider_unavailable(api_app, oidc_provider):
    """An access token while the provider is unreachable should return 503."""
    oidc_provider.error = requests.ConnectionError("unreachable")
    response = api_app.get("/api/domains", headers={"Authorization": "Bearer unknown"})
    assert response.status_code == 503


def test_api_openapi_without_token(api_app):
    """The OpenAPI schema should not need a token, so the CLI can build its commands."""
    del api_app.headers["Authorization"]
    response = api_app.get("/api/openapi.json")
    assert response.status_code == 200


def test_api_loopback_without_token(api_app):
    """A request from loopback, like the CLI inside the container, should need no token."""
    with TestClient(api_app.app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
        response = client.get("/api/domains")

    assert response.status_code == 200


def test_api_forwarded_loopback_without_token(api_app):
    """A request claiming loopback in a header should still need a token."""
    del api_app.headers["Authorization"]
    response = api_app.get("/api/domains", headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"})
    assert response.status_code == 401


def test_api_tokens_post(api_app):
    """Posting a token should return it once, and it should authorize the API."""
    response = api_app.post("/api/tokens", json={"name": "laptop"})
    assert_that(response.json(), has_entries(name="laptop", access="rw", last_used=None))
    token = response.json()["token"]
    response = api_app.get("/api/domains", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_api_tokens_get(api_app):
    """Getting tokens should list them, without the tokens or their hashes."""
    api_app.post("/api/tokens", json={"name": "laptop"})
    response = api_app.get("/api/tokens")
    assert_that(response.json(), has_item(has_entries(name="laptop")))
    for token in response.json():
        assert_that(token, not_(has_key("token")))
        assert_that(token, not_(has_key("token_hash")))


def test_api_tokens_get_last_used(api_app):
    """Getting tokens should show when the one of the request was last used."""
    response = api_app.get("/api/tokens")
    assert_that(response.json(), has_item(has_entries(name="test", last_used=not_(None))))


def test_api_tokens_post_duplicate(api_app):
    """Posting a token with the name of another should return 409."""
    response = api_app.post("/api/tokens", json={"name": "test"})
    assert response.status_code == 409


def test_api_tokens_delete(api_app):
    """Deleting a token should revoke it."""
    response = api_app.post("/api/tokens", json={"name": "laptop"})
    token_id, token = response.json()["id"], response.json()["token"]
    api_app.delete(f"/api/tokens/{token_id}")
    response = api_app.get("/api/domains", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_api_tokens_delete_unknown(api_app):
    """Deleting an unknown token should return 404."""
    response = api_app.delete("/api/tokens/0")
    assert response.status_code == 404


def test_api_read_only_token(api_app, unique):
    """A read-only token should read the API, but writing should return 403."""
    token = api_app.post("/api/tokens", json={"name": "monitor", "access": "ro"}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert api_app.get("/api/domains", headers=headers).status_code == 200
    response = api_app.post("/api/domains", json={"domain": unique("domain"), "restart_sogo": False}, headers=headers)
    assert response.status_code == 403


def audit_lines(caplog):
    """Messages of the audit log of the API."""
    return [r.getMessage() for r in caplog.records if r.name == "taramail.audit"]


def test_api_audit_write(api_app, caplog, unique):
    """A write with a token should log the token's name, the request and its status."""
    domain = unique("domain")
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", json={"domain": domain, "restart_sogo": False})
    api_app.delete(f"/api/domains/{domain}")
    assert audit_lines(caplog) == [
        f'token:test POST /api/domains 200 {{"domain": "{domain}", "restart_sogo": false}}',
        f"token:test DELETE /api/domains/{domain} 200",
    ]


def test_api_audit_read(api_app, caplog):
    """A read should not be logged."""
    caplog.set_level("INFO", "taramail.audit")
    api_app.get("/api/domains")
    assert audit_lines(caplog) == []


def test_api_audit_refused(api_app, caplog, unique):
    """A write refused before anyone was authenticated should be logged as -."""
    del api_app.headers["Authorization"]
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", json={"domain": "example.com", "restart_sogo": False})
    assert audit_lines(caplog) == ['- POST /api/domains 401 {"domain": "example.com", "restart_sogo": false}']


def test_api_audit_loopback(api_app, caplog):
    """A write from loopback should be logged as localhost."""
    caplog.set_level("INFO", "taramail.audit")
    with TestClient(api_app.app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
        client.delete("/api/tokens/0")

    assert audit_lines(caplog) == ["localhost DELETE /api/tokens/0 404"]


def test_api_audit_forged_line(api_app, caplog):
    """A newline in a token name should not start a forged audit line."""
    token = api_app.post("/api/tokens", json={"name": "evil\ntoken:admin"}).json()["token"]
    caplog.set_level("INFO", "taramail.audit")
    caplog.clear()
    api_app.delete("/api/tokens/0", headers={"Authorization": f"Bearer {token}"})
    assert audit_lines(caplog) == ["token:evil_token:admin DELETE /api/tokens/0 404"]


@pytest.mark.parametrize("value, expected", [
    ("/api/domains", "/api/domains"),
    ("/api/tokens/0\ntoken:admin", "/api/tokens/0_token:admin"),
    ("a\rb\x00c\x7fd", "a_b_c_d"),
])
def test_printable(value, expected):
    """Control characters should be replaced, so a value cannot start a forged log line."""
    assert printable(value) == expected


def test_api_audit_password_masked(api_app, caplog, mailbox_username):
    """Passwords in the parameters of a write should be masked."""
    caplog.set_level("INFO", "taramail.audit")
    api_app.put(f"/api/mailboxes/{mailbox_username}", json={"password": "Secret-123", "password2": "Secret-123", "name": "Bob"})
    [line] = audit_lines(caplog)
    assert "Secret-123" not in line
    assert line.endswith(' {"password": "*", "password2": "*", "name": "Bob"}')


def test_api_audit_invalid_json(api_app, caplog):
    """A body that is not JSON should be logged as -, never as is.

    FastAPI refuses it before authenticating, so the admin is - too.
    """
    caplog.set_level("INFO", "taramail.audit")
    api_app.post("/api/domains", content=b"password=Secret-123", headers={"Content-Type": "application/json"})
    assert audit_lines(caplog) == ["- POST /api/domains 422 -"]


@pytest.mark.parametrize("value, expected", [
    ({"password": "x", "name": "y"}, {"password": "*", "name": "y"}),
    ({"Password2": "x", "client_secret": "x", "api_key": "x", "token": "x"},
     {"Password2": "*", "client_secret": "*", "api_key": "*", "token": "*"}),
    ({"relay": {"password": "x"}, "list": [{"passwd": "x"}, "y"]}, {"relay": {"password": "*"}, "list": [{"passwd": "*"}, "y"]}),
    ({"password": {"nested": "x"}}, {"password": "*"}),
    (["x", 1, None], ["x", 1, None]),
])
def test_mask_secrets(value, expected):
    """Values of secret parameters should be masked at any depth."""
    assert mask_secrets(value) == expected
