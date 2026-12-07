# App passwords (mail SSO, Phase B)

## Goal

People who sign in to webmail with single sign-on may have no mailbox
password, or should not type it in every mail app. An app password is a
random password, one per app, that works only for the services it allows,
and that the user can revoke without touching anything else.

Constraints:

- **Provider-neutral.** The identity provider never checks IMAP/SMTP
  passwords: that is Keycloak-only in mailcow (`mailpassword_flow`), and
  taramail stays deployable without any provider.
- **Standalone.** Without single sign-on, app passwords still work: admins
  manage them through the API, and users through the self-service page
  once they sign in another way (see Open questions).
- taramail stays a client of identity providers, never one itself.

## What exists already

- `app_passwd` table, `AppPasswdModel` (`backend/taramail/models.py:108`):
  name, mailbox, domain, password hash, `imap/smtp/dav/eas/pop3/sieve_access`,
  `active`.
- `user_acl.app_passwds` (`models.py:535`): whether a mailbox may have app
  passwords.
- Dovecot's Lua passdb (`passwd-verify.lua` in `dovecot/docker-entrypoint.sh:136`)
  already accepts active app passwords for imap, smtp, sieve and pop3, per
  the app password's own `*_access` flag, and logs them to `sasl_log` with
  their id.
- `sasl_log.app_password` stores which app password signed in, for a
  "last used" date.
- `hash_password`/`verify_password` (`backend/taramail/password.py`),
  BLF-CRYPT like mailbox passwords.
- `AuthManager` takes a list of backends (`backend/taramail/auth.py:80`),
  so DAV/EAS through `/sogo-auth` can gain an app password backend.
- The SSO session (`backend/taramail/sso.py`) identifies the signed-in
  mailbox, for the self-service page.

## Gaps

1. **`sasl_log` is never written by Dovecot.** The Lua script inserts into
   `real_rip`, but the table's column is `real_ip`
   (`backend/alembic/versions/cf1ffc14619b_add_sasl_logs.py:29`), and the script
   ignores the error. From reading the code; confirm on a running stack.
   Without it, neither last logins nor "last used" work.
2. **App passwords can exceed the mailbox's access.** The app password query
   checks only `app_passwd.<service>_access`, not the mailbox's
   `user_attributes.<service>_access` nor `force_pw_update`, unlike the
   mailbox password query just above it. An app password must never grant
   more than its mailbox.
3. **`user_acl.app_passwds` is not enforced** anywhere.
4. **DAV and EAS don't accept app passwords**: they authenticate through
   `/sogo-auth`, whose only backend is `AuthMailboxBackend`.
5. **No manager or API**, and no page for users.

## Plan

Each step is a small PR, in this order.

### 1. Fix the Dovecot logging and access checks

- Lua: insert into `real_ip`.
- Lua app password query: also require the mailbox's
  `user_attributes.<service>_access = 1` and `user_acl.app_passwds = 1`.
- Integration test in `tests/integration/test_dovecot.py`, with
  `doveadm auth test`: an app password signs in to IMAP and writes a
  `sasl_log` row with its id. It's refused when the mailbox's
  `imap_access` is off, or when `user_acl.app_passwds` is off.

### 2. `AppPasswordManager` and admin API

`backend/taramail/app_password.py`, following `alias.py`/`mailbox.py`:

- `AppPasswordCreate(name, imap_access, smtp_access, dav_access,
  eas_access, pop3_access, sieve_access)`: all default to true, like
  mailcow.
- `AppPasswordDetails(id, name, *_access, active, created, last_used)`:
  never the hash. `last_used` comes from `sasl_log`.
- `create(mailbox, create) -> (details, password)`: generates the password
  with `secrets.token_urlsafe`, stores only its hash, and returns the plain
  password once. Refuses when `user_acl.app_passwds` is off.
- `get_app_passwords(mailbox)`, `update(id, ...)` (name, access flags,
  active), `delete(id)`.
- Deleting a mailbox deletes its app passwords (explicitly, like the other
  tables in `delete_mailbox`).

Admin API under `/api/mailboxes/{username}/app_passwords` (LAN only, like
the rest of `/api`): `GET`, `POST` (returns the password once), `PUT
/{id}`, `DELETE /{id}`. The CLI picks these up from the OpenAPI schema.

Unit tests like `test_mailbox.py`/`test_api.py`.

### 3. DAV and EAS with app passwords

`AuthAppPasswordBackend` in `auth.py`, added to `get_auth_manager` after
`AuthMailboxBackend`. It accepts an active app password whose own
`<service>_access` and the mailbox's are both on. Unit tests like
`test_auth.py`, including that the mailbox's flags win.

### 4. Self-service page

Server-rendered with the API's existing Jinja2 environment, no frontend
build:

- `GET /account/app-passwords`: requires an SSO session (redirects to
  `/sso/login` otherwise). Lists the user's app passwords with their
  services and last use, plus a form to create one.
- `POST /account/app-passwords`: creates one and shows its password once,
  with the settings to use (server, ports, username).
- `POST /account/app-passwords/{id}/delete`: revokes one.
- POST forms with a CSRF token tied to the session (the cookie is
  SameSite=Lax, but the forms change state).
- nginx: `location /account/` proxies to the API like `/sso/`.
- 404 when single sign-on isn't configured, like `/sso/*`.
- English and French, like the rest of taram.

Unit tests through `api_app` with the fake provider: no session redirects,
a session lists only its own mailbox's app passwords, another user's id
can't be deleted, a create without a valid CSRF token is refused.

### 5. Link to it

See Open questions; probably a button in SOGo's toolbar, patched like the
logout default in `sogo/Dockerfile`.

## Open questions

- **Where users find the page**: a SOGo toolbar button (mailcow adds a
  "Preferences" button the same way), a card or menu entry on taram.ca, or
  both?
- **Without single sign-on**, should the page also accept the mailbox
  password (Basic), so standalone users can manage their own app passwords?
  Plan: not in this phase; admins use the API.
- **Expiry**: should app passwords expire, or only be revoked? Plan: no
  expiry, like mailcow; "last used" helps spot stale ones.
- **Limits**: a maximum number per mailbox? Plan: none, until needed.

## Out of scope

- Checking IMAP/SMTP passwords against the identity provider.
- Creating mailboxes from identity provider accounts (Phase C).
- OAuth2 for mail clients (XOAUTH2/OAUTHBEARER): provider-specific in
  practice, and mail apps need a registered client per provider.
