"""API service."""

from __future__ import annotations

import json
import logging
import re
from base64 import b64encode
from pathlib import Path
from typing import Annotated

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    FastAPI,
    HTTPException,
    Request,
    Response,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import (
    JSONResponse,
    RedirectResponse,
)
from fastapi.routing import APIRoute
from fastapi.security import (
    HTTPBasic,
    HTTPBasicCredentials,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import (
    Environment,
    FileSystemLoader,
    select_autoescape,
)
from prometheus_client import (
    REGISTRY,
    generate_latest,
)
from prometheus_fastapi_instrumentator import Instrumentator
from pydantic import EmailStr

from taramail.admin import READ_METHODS
from taramail.alias import (
    AliasAlreadyExistsError,
    AliasCreate,
    AliasDetails,
    AliasManager,
    AliasNotFoundError,
    AliasUpdate,
    AliasValidationError,
)
from taramail.api_token import (
    ApiTokenAlreadyExistsError,
    ApiTokenCreate,
    ApiTokenCreated,
    ApiTokenDetails,
    ApiTokenNotFoundError,
    ApiTokenValidationError,
)
from taramail.auth import (
    AuthContext,
    AuthDeniedError,
    AuthMailboxBackend,
    AuthManager,
)
from taramail.db import db_transaction
from taramail.deps import (
    ApiTokenManagerDep,
    DbDep,
    MemcachedDep,
    OptionalSSOManagerDep,
    QueueDep,
    SogoCredsDep,
    SSOManagerDep,
    StoreDep,
    require_admin,
)
from taramail.dkim import (
    DKIMAlreadyExistsError,
    DKIMCreate,
    DKIMDetails,
    DKIMDuplicate,
    DKIMManager,
    DKIMNotFoundError,
)
from taramail.domain import (
    DomainAlreadyExistsError,
    DomainCreate,
    DomainDetails,
    DomainManager,
    DomainNotFoundError,
    DomainUpdate,
    DomainValidationError,
)
from taramail.forwarding_host import (
    ForwardingHostCreate,
    ForwardingHostDetails,
    ForwardingHostManager,
    ForwardingHostNotFoundError,
    ForwardingHostUpdate,
    ForwardingHostValidationError,
)
from taramail.mailbox import (
    MailboxAlreadyExistsError,
    MailboxCreate,
    MailboxDetails,
    MailboxManager,
    MailboxNotFoundError,
    MailboxUpdate,
    MailboxValidationError,
)
from taramail.oidc import OIDCError
from taramail.password import (
    PasswordPolicy,
    PasswordPolicyManager,
    PasswordPolicyUpdate,
    PasswordValidationError,
)
from taramail.relayhost import (
    RelayHostAlreadyExistsError,
    RelayHostCreate,
    RelayHostDetails,
    RelayHostManager,
    RelayHostNotFoundError,
    RelayHostUpdate,
    RelayHostValidationError,
)
from taramail.rspamd import (
    RspamdAliasexp,
    RspamdBcc,
    RspamdMapDetails,
    RspamdMapNotFoundError,
    RspamdMaps,
    RspamdMapUpdate,
    RspamdMapValidationError,
    RspamdSettings,
)
from taramail.schemas import (
    AliasStr,
    DomainStr,
)
from taramail.sogo import Sogo
from taramail.spf import (
    DNSResolver,
    SPFResolver,
)
from taramail.sso import (
    SESSION_COOKIE,
    STATE_COOKIE,
    SSOError,
    SSOStateError,
)
from taramail.transport import (
    TransportAlreadyExistsError,
    TransportCreate,
    TransportDetails,
    TransportManager,
    TransportNotFoundError,
    TransportUpdate,
    TransportValidationError,
)

logger = logging.getLogger("uvicorn")
audit_logger = logging.getLogger("taramail.audit")
app = FastAPI(
    docs_url="/api/swagger",
    openapi_url="/api/openapi.json",
)
api_router = APIRouter(prefix="/api", dependencies=[Depends(require_admin)])

env = Environment(
    loader=FileSystemLoader(Path(__file__).with_name("templates")),
    autoescape=select_autoescape(["j2"]),
)
env.filters["regex_replace"] = lambda s, p, r: re.sub(p, r, s)
templates = Jinja2Templates(env=env)


def get_alias_manager(db: DbDep, domain_manager: DomainManagerDep, sogo: SogoDep):
    return AliasManager(db, domain_manager, sogo)

AliasManagerDep = Annotated[AliasManager, Depends(get_alias_manager)]

def get_auth_manager(db: DbDep):
    backends = [
        AuthMailboxBackend(db)
    ]
    return AuthManager(backends)

AuthManagerDep = Annotated[AuthManager, Depends(get_auth_manager)]

def get_dkim_manager(store: StoreDep):
    return DKIMManager(store)

DKIMManagerDep = Annotated[DKIMManager, Depends(get_dkim_manager)]

def get_domain_manager(db: DbDep, store: StoreDep, sogo: SogoDep):
    return DomainManager(db, store, sogo=sogo)

DomainManagerDep = Annotated[DomainManager, Depends(get_domain_manager)]

def get_forwarding_host_manager(store: StoreDep):
    return ForwardingHostManager(store, SPFResolver(DNSResolver()))

ForwardingHostManagerDep = Annotated[ForwardingHostManager, Depends(get_forwarding_host_manager)]

def get_mailbox_manager(db: DbDep, password_policy_manager: PasswordPolicyManagerDep, store: StoreDep, sogo: SogoDep):
    return MailboxManager(db, store, password_policy_manager, sogo)

MailboxManagerDep = Annotated[MailboxManager, Depends(get_mailbox_manager)]

def get_password_policy_manager(store: StoreDep):
    return PasswordPolicyManager(store)

PasswordPolicyManagerDep = Annotated[PasswordPolicyManager, Depends(get_password_policy_manager)]

def get_relayhost_manager(db: DbDep):
    return RelayHostManager(db)

RelayHostManagerDep = Annotated[RelayHostManager, Depends(get_relayhost_manager)]

def get_rspamd_settings(db: DbDep):
    return RspamdSettings(db)

RspamdSettingsDep = Annotated[RspamdSettings, Depends(get_rspamd_settings)]

def get_rspamd_aliasexp(db: DbDep, store: StoreDep):
    return RspamdAliasexp(db, store)

RspamdAliasexpDep = Annotated[RspamdAliasexp, Depends(get_rspamd_aliasexp)]

def get_rspamd_bcc(db: DbDep):
    return RspamdBcc(db)

RspamdBccDep = Annotated[RspamdBcc, Depends(get_rspamd_bcc)]

def get_rspamd_maps():
    return RspamdMaps(Path("/etc/rspamd/custom"))

RspamdMapsDep = Annotated[RspamdMaps, Depends(get_rspamd_maps)]

def get_sogo(db: DbDep, memcached: MemcachedDep):
    return Sogo(db, memcached)

SogoDep = Annotated[Sogo, Depends(get_sogo)]

def get_transport_manager(db: DbDep):
    return TransportManager(db)

TransportManagerDep = Annotated[TransportManager, Depends(get_transport_manager)]


@api_router.get("/domains")
def get_domains(manager: DomainManagerDep) -> list[str]:
    return [d.domain for d in manager.get_domains()]


@api_router.get("/domains/{domain}")
def get_domain(domain: DomainStr, manager: DomainManagerDep) -> DomainDetails:
    return manager.get_domain_details(domain)


@api_router.post("/domains")
def post_domain(create: DomainCreate, manager: DomainManagerDep) -> DomainDetails:
    with db_transaction(manager.db):
        domain = manager.create_domain(create)
    return manager.get_domain_details(domain.domain)


@api_router.put("/domains/{domain}")
def put_domain(domain: DomainStr, update: DomainUpdate, manager: DomainManagerDep) -> DomainDetails:
    with db_transaction(manager.db):
        domain = manager.update_domain(domain, update)

    return manager.get_domain_details(domain.domain)


@api_router.delete("/domains/{domain}")
def delete_domain(domain: DomainStr, manager: DomainManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_domain(domain)


@api_router.get("/mailboxes")
def get_mailboxes(manager: MailboxManagerDep) -> list[str]:
    return [m.username for m in manager.get_mailboxes()]


@api_router.get("/mailboxes/{username}")
def get_mailbox(username: EmailStr, manager: MailboxManagerDep) -> MailboxDetails:
    return manager.get_mailbox_details(username)


@api_router.post("/mailboxes")
def post_mailbox(create: MailboxCreate, manager: MailboxManagerDep) -> MailboxDetails:
    with db_transaction(manager.db):
        mailbox = manager.create_mailbox(create)
    return manager.get_mailbox_details(mailbox.username)


@api_router.put("/mailboxes/{username}")
def put_mailbox(username: EmailStr, update: MailboxUpdate, manager: MailboxManagerDep) -> MailboxDetails:
    with db_transaction(manager.db):
        mailbox = manager.update_mailbox(username, update)

    return manager.get_mailbox_details(mailbox.username)


@api_router.delete("/mailboxes/{username}")
def delete_mailbox(username: EmailStr, manager: MailboxManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_mailbox(username)


@api_router.get("/aliases")
def get_aliases(domain: DomainStr, manager: AliasManagerDep) -> list[str]:
    return [a.address for a in manager.get_aliases(domain)]


@api_router.get("/aliases/{address}")
def get_alias(address: AliasStr, manager: AliasManagerDep) -> AliasDetails:
    return manager.get_alias_details(address)


@api_router.post("/aliases")
def post_alias(create: AliasCreate, manager: AliasManagerDep) -> AliasDetails:
    with db_transaction(manager.db):
        alias = manager.create_alias(create)
    return manager.get_alias_details(alias.address)


@api_router.put("/aliases/{address}")
def put_alias(address: AliasStr, update: AliasUpdate, manager: AliasManagerDep) -> AliasDetails:
    with db_transaction(manager.db):
        alias = manager.update_alias(address, update)

    return manager.get_alias_details(alias.address)


@api_router.delete("/aliases/{address}")
def delete_alias(address: AliasStr, manager: AliasManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_alias(address)


@api_router.get("/forwardinghosts")
def get_forwarding_hosts(manager: ForwardingHostManagerDep) -> list[ForwardingHostDetails]:
    return manager.get_forwarding_hosts()


@api_router.get("/forwardinghosts/{host:path}")
def get_forwarding_host(host: str, manager: ForwardingHostManagerDep) -> ForwardingHostDetails:
    return manager.get_forwarding_host_details(host)


@api_router.post("/forwardinghosts")
def post_forwarding_host(create: ForwardingHostCreate, manager: ForwardingHostManagerDep) -> list[str]:
    return manager.add_forwarding_host(create)


@api_router.put("/forwardinghosts/{host:path}")
def put_forwarding_host(host: str, update: ForwardingHostUpdate, manager: ForwardingHostManagerDep) -> None:
    manager.update_forwarding_host(host, update)


@api_router.delete("/forwardinghosts/{host:path}")
def delete_forwarding_host(host: str, manager: ForwardingHostManagerDep) -> None:
    manager.delete_forwarding_host(host)


@api_router.get("/relayhosts")
def get_relayhosts(manager: RelayHostManagerDep) -> list[int]:
    return [r.id for r in manager.get_relayhosts()]


@api_router.get("/relayhosts/{relayhost_id}")
def get_relayhost(relayhost_id: int, manager: RelayHostManagerDep) -> RelayHostDetails:
    return manager.get_relayhost_details(relayhost_id)


@api_router.post("/relayhosts")
def post_relayhost(create: RelayHostCreate, manager: RelayHostManagerDep) -> RelayHostDetails:
    with db_transaction(manager.db):
        relayhost = manager.create_relayhost(create)
    return manager.get_relayhost_details(relayhost.id)


@api_router.put("/relayhosts/{relayhost_id}")
def put_relayhost(relayhost_id: int, update: RelayHostUpdate, manager: RelayHostManagerDep) -> RelayHostDetails:
    with db_transaction(manager.db):
        manager.update_relayhost(relayhost_id, update)

    return manager.get_relayhost_details(relayhost_id)


@api_router.delete("/relayhosts/{relayhost_id}")
def delete_relayhost(relayhost_id: int, manager: RelayHostManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_relayhost(relayhost_id)


@api_router.get("/transports")
def get_transports(manager: TransportManagerDep) -> list[int]:
    return [t.id for t in manager.get_transports()]


@api_router.get("/transports/{transport_id}")
def get_transport(transport_id: int, manager: TransportManagerDep) -> TransportDetails:
    return manager.get_transport_details(transport_id)


@api_router.post("/transports")
def post_transport(create: TransportCreate, manager: TransportManagerDep) -> TransportDetails:
    with db_transaction(manager.db):
        transport = manager.create_transport(create)
    return manager.get_transport_details(transport.id)


@api_router.put("/transports/{transport_id}")
def put_transport(transport_id: int, update: TransportUpdate, manager: TransportManagerDep) -> TransportDetails:
    with db_transaction(manager.db):
        manager.update_transport(transport_id, update)

    return manager.get_transport_details(transport_id)


@api_router.delete("/transports/{transport_id}")
def delete_transport(transport_id: int, manager: TransportManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_transport(transport_id)


@api_router.get("/dkim")
def get_dkim_keys(manager: DKIMManagerDep) -> dict[str, str]:
    return manager.get_keys()


@api_router.get("/dkim/{domain}")
def get_dkim_details(domain: DomainStr, manager: DKIMManagerDep) -> DKIMDetails:
    return manager.get_details(domain)


@api_router.post("/dkim")
def post_dkim(create: DKIMCreate, manager: DKIMManagerDep) -> DKIMDetails:
    manager.create_key(create)
    return manager.get_details(create.domain)


@api_router.post("/dkim/duplicate")
def post_dkim_duplicate(duplicate: DKIMDuplicate, manager: DKIMManagerDep) -> DKIMDetails:
    manager.duplicate_key(duplicate)
    return manager.get_details(duplicate.to_domain)


@api_router.delete("/dkim/{domain}")
def delete_dkim(domain: DomainStr, manager: DKIMManagerDep) -> None:
    manager.delete_key(domain)


@api_router.get("/password_policy")
def get_password_policy(manager: PasswordPolicyManagerDep) -> PasswordPolicy:
    return manager.get_policy()


@api_router.put("/password_policy")
def put_password_policy(policy_update: PasswordPolicyUpdate, manager: PasswordPolicyManagerDep) -> PasswordPolicy:
    return manager.update_policy(policy_update)


@api_router.delete("/password_policy")
def delete_password_policy(manager: PasswordPolicyManagerDep) -> None:
    manager.reset_policy()


@api_router.get("/rspamd/maps")
def get_rspamd_maps(maps: RspamdMapsDep) -> list[str]:
    return maps.get_maps()


@api_router.get("/rspamd/maps/{map_name}")
def get_rspamd_map(map_name: str, maps: RspamdMapsDep) -> RspamdMapDetails:
    return maps.get_map_details(map_name)


@api_router.put("/rspamd/maps/{map_name}")
def put_rspamd_map(map_name: str, update: RspamdMapUpdate, maps: RspamdMapsDep) -> RspamdMapDetails:
    return maps.update_map(map_name, update)


@api_router.get("/tokens")
def get_tokens(manager: ApiTokenManagerDep) -> list[ApiTokenDetails]:
    return manager.get_tokens()


@api_router.post("/tokens")
def post_token(create: ApiTokenCreate, manager: ApiTokenManagerDep) -> ApiTokenCreated:
    """Create a token, shown only in this response."""
    with db_transaction(manager.db):
        model, token = manager.create_token(create)
        details = ApiTokenDetails.model_validate(model)

    return ApiTokenCreated(**details.model_dump(), token=token)


@api_router.delete("/tokens/{token_id}")
def delete_token(token_id: int, manager: ApiTokenManagerDep) -> None:
    with db_transaction(manager.db):
        manager.delete_token(token_id)


app.include_router(api_router)


@app.api_route("/rspamd/settings", methods=["GET", "HEAD"], include_in_schema=False)
def get_rspamd_settings(request: Request, settings: RspamdSettingsDep) -> Response:
    return templates.TemplateResponse(request, "rspamd_settings.j2", {
        "allowed_domains_regex": settings.get_allowed_domains_regex(),
        "internal_aliases": settings.get_internal_aliases(),
        "custom_scores": settings.get_custom_scores(),
        "sogo_wl": settings.get_sogo_wl(),
        "whitelist_blocks": settings.get_blocks("whitelist_from", "whitelist_from_mime"),
        "blacklist_blocks": settings.get_blocks("blacklist_from", "blacklist_from_mime"),
    })


@app.get("/rspamd/taghandler", include_in_schema=False)
def get_rspamd_taghandler(request: Request, aliasexp: RspamdAliasexpDep) -> Response:
    """Get how the recipient's mailbox handles tagged mail."""
    rcpt = request.headers.get("Rcpt")
    content = aliasexp.get_tag_handler(rcpt)
    return Response(content=content, media_type="text/plain")


@app.get("/rspamd/bcc", include_in_schema=False)
def get_rspamd_bcc(request: Request, bcc: RspamdBccDep) -> Response:
    """Get BCC destination for recipient or sender."""
    rcpt = request.headers.get("Rcpt")
    sender = request.headers.get("From")
    content = bcc.get_bcc_dest(rcpt, sender)
    return Response(content=content, media_type="text/plain")


@app.get("/rspamd/error", include_in_schema=False)
async def get_rspamd_error(request: Request, queue: QueueDep) -> None:
    await queue.publish("F2B_CHANNEL", f"Rspamd UI: Invalid password by {request.client.host}")
    raise HTTPException(401, "Invalid password")


security = HTTPBasic(auto_error=False)

@app.get("/sogo-auth", include_in_schema=False)
async def get_sogo_auth(
    credentials: Annotated[HTTPBasicCredentials | None, Depends(security)],
    manager: AuthManagerDep,
    sso: OptionalSSOManagerDep,
    sogo_creds: SogoCredsDep,
    queue: QueueDep,
    request: Request,
    response: Response,
    session_id: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> None:
    ip = request.headers.get("X-Real-IP", request.client.host)
    original_uri = request.headers.get("X-Original-URI", "")
    if re.match(r"^(\/SOGo|)\/dav.*", original_uri):
        service = "dav"
    elif re.match(r"^(/SOGo|)/Microsoft-Server-ActiveSync", original_uri):
        service = "eas"
    else:
        service = "api"

    if credentials:
        username = credentials.username
        password = credentials.password
        context = AuthContext(ip=ip, service=service)
        try:
            authenticated = await run_in_threadpool(manager.authenticate, username, password, context)
        except AuthDeniedError:
            logger.warning("mail UI: Login denied for %s by %s", username, ip)
            raise HTTPException(401, "Invalid login") from None

        if not authenticated:
            message = f"mail UI: Invalid password for {username} by {ip}"
            logger.warning(message)
            await queue.publish("F2B_CHANNEL", message)
            raise HTTPException(401, "Invalid login")

    elif sso and session_id and (username := await run_in_threadpool(sso.get_session_username, session_id)):
        password = sogo_creds.read_password()
    elif sso and service == "api":
        # 403, not 401, so nginx sends browsers to /sso/login but DAV and EAS clients keep their challenge.
        raise HTTPException(403, "Sign in with single sign-on")
    else:
        response.headers["X-User"] = ""
        response.headers["X-Auth"] = ""
        response.headers["X-Auth-Type"] = ""
        return

    basic = b64encode(f"{username}:{password}".encode()).decode()
    response.headers["X-User"] = username
    response.headers["X-Auth"] = f"Basic {basic}"
    response.headers["X-Auth-Type"] = "Basic"


@app.get("/sso/login", include_in_schema=False)
def get_sso_login(sso: SSOManagerDep) -> RedirectResponse:
    try:
        url, state = sso.start_login()
    except OIDCError as e:
        logger.warning("mail UI: SSO provider unavailable: %s", e)
        raise HTTPException(503, "The sign-in provider is unavailable, try again later") from None

    response = RedirectResponse(url)
    response.set_cookie(STATE_COOKIE, state, max_age=600, path="/sso/", secure=True, httponly=True, samesite="lax")
    return response


@app.get("/sso/callback", include_in_schema=False)
def get_sso_callback(
    code: str,
    state: str,
    sso: SSOManagerDep,
    state_cookie: Annotated[str | None, Cookie(alias=STATE_COOKIE)] = None,
) -> RedirectResponse:
    if state != state_cookie:
        raise HTTPException(400, "Login state mismatch")

    try:
        with db_transaction(sso.db):
            session_id = sso.finish_login(code, state)
    except SSOStateError:
        raise HTTPException(400, "The sign-in expired, try again") from None
    except SSOError as e:
        logger.warning("mail UI: SSO login refused: %s", e)
        raise HTTPException(403, "This account has no webmail access") from None
    except OIDCError as e:
        logger.warning("mail UI: SSO login failed: %s", e)
        raise HTTPException(400, "Login failed") from None

    response = RedirectResponse("/SOGo/", 303)
    response.set_cookie(SESSION_COOKIE, session_id, secure=True, httponly=True, samesite="lax")
    response.delete_cookie(STATE_COOKIE, path="/sso/")
    return response


@app.get("/sso/logout", include_in_schema=False)
def get_sso_logout(
    sso: SSOManagerDep,
    session_id: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> RedirectResponse:
    response = RedirectResponse(sso.logout(session_id) or "/SOGo/", 303)
    response.delete_cookie(SESSION_COOKIE)
    return response


error_handlers = {
    AliasAlreadyExistsError: 409,
    AliasNotFoundError: 404,
    AliasValidationError: 400,
    ApiTokenAlreadyExistsError: 409,
    ApiTokenNotFoundError: 404,
    ApiTokenValidationError: 400,
    DKIMAlreadyExistsError: 409,
    DKIMNotFoundError: 404,
    DomainAlreadyExistsError: 409,
    DomainNotFoundError: 404,
    DomainValidationError: 400,
    ForwardingHostNotFoundError: 404,
    ForwardingHostValidationError: 400,
    MailboxAlreadyExistsError: 409,
    MailboxNotFoundError: 404,
    MailboxValidationError: 400,
    PasswordValidationError: 400,
    RelayHostAlreadyExistsError: 409,
    RelayHostNotFoundError: 404,
    RelayHostValidationError: 400,
    RspamdMapNotFoundError: 404,
    RspamdMapValidationError: 400,
    TransportAlreadyExistsError: 409,
    TransportNotFoundError: 404,
    TransportValidationError: 400,
}

def create_error_handler(exc_class, status_code):
    async def error_handler(request: Request, exc: Exception):
        logger.warning(f"{exc_class.__name__} at {request.url}: {exc}")
        return JSONResponse(
            status_code=status_code,
            content={"error": exc_class.__name__, "detail": str(exc)},
        )
    return error_handler

for exc_type, status in error_handlers.items():
    app.exception_handler(exc_type)(create_error_handler(exc_type, status))


def printable(value: str) -> str:
    """Value with its control characters replaced, so it cannot start a forged log line."""
    return re.sub(r"[\x00-\x1f\x7f]", "_", value)


# Names of parameters whose values are masked in the audit log: too broad is harmless, too narrow leaks.
SECRET_PARAMETER = re.compile(r"pass|secret|token|key", re.IGNORECASE)


def mask_secrets(value):
    """Value with the values of secret parameters replaced by ``*``, at any depth."""
    if isinstance(value, dict):
        return {k: "*" if SECRET_PARAMETER.search(k) else mask_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_secrets(v) for v in value]
    return value


def audit_parameters(body: bytes) -> str:
    """Parameters of a JSON request body for the audit log, with secrets masked, or - when not JSON."""
    if not body:
        return ""

    try:
        # json.dumps escapes control characters, so parameters cannot start a forged log line.
        return " " + json.dumps(mask_secrets(json.loads(body)))
    except ValueError:
        return " -"


@app.middleware("http")
async def log_api_writes(request: Request, call_next):
    """Log who made each write to the API, with its parameters and status."""
    if not request.url.path.startswith("/api/") or request.method in READ_METHODS:
        return await call_next(request)

    parameters = audit_parameters(await request.body())
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        # "-" when no admin was authenticated, like a request refused with 401 or 403.
        admin = getattr(request.state, "admin", "-")
        audit_logger.info(
            "%s %s %s %s%s", printable(admin), request.method, printable(request.url.path), status_code, parameters,
        )


@app.exception_handler(Exception)
async def exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception at {request.url}")
    return JSONResponse(
        status_code=500,
        content={"error": "Unhandled exception"},
    )


Instrumentator(
    should_group_status_codes=True,
    should_ignore_untemplated=True,
    excluded_handlers=["/metrics"],
).instrument(app)

@app.get("/metrics", include_in_schema=False)
def metrics():
    return Response(content=generate_latest(REGISTRY), media_type="text/plain")


app.mount("/docs", StaticFiles(directory="./build/html", html=True, check_dir=False))

# Simplify operation IDs to use route names.
for route in [*app.routes, *api_router.routes]:
    if isinstance(route, APIRoute):
        route.operation_id = route.name
