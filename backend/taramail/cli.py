"""Command-line interface."""

import json
import os
import sys
import time
from argparse import (
    ArgumentParser,
    FileType,
    RawDescriptionHelpFormatter,
)
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from textwrap import dedent
from typing import TextIO

import urllib3
from attrs import define, field
from lookuper import lookup
from more_itertools import bucket, only
from requests.auth import AuthBase
from requests.exceptions import RequestException

from taramail.http import HTTPSession
from taramail.oidc import OIDCClient, OIDCError

DEFAULT_API_URL = "https://mail.taram.ca/"
DEFAULT_OIDC_DISCOVERY_URL = "https://id.taram.ca/auth/realms/taram/.well-known/openid-configuration"
DEFAULT_OIDC_CLIENT_ID = "taramail-cli"


def get_token_cache_path() -> Path:
    """Path of the cached OAuth tokens, under the XDG cache directory."""
    cache_home = os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(cache_home) / "taramail" / "token.json"


@define
class OAuthDeviceAuth(AuthBase):
    """Send the cached OAuth access token, and log in with the device flow on a 401.

    Without a cached token, a request goes without one, so a client on the
    API's loopback never logs in. An expired token is refreshed before
    sending, since nginx logs each token the API refuses for netfilter to
    ban. On a 401, the refresh token gets a new access token, or else the
    user approves a device login in a browser; then the request is sent
    again, once.
    """

    oidc: OIDCClient
    cache_path: Path
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.time
    output: TextIO = field(factory=lambda: sys.stderr)

    def __call__(self, r):
        tokens = self.load()
        if tokens and tokens.get("expires_at", 0) <= self.clock():
            tokens = self.refresh() or {}
            if tokens:
                self.save(tokens)

        if access_token := tokens.get("access_token"):
            r.headers["Authorization"] = f"Bearer {access_token}"

        r.register_hook("response", self.handle_401)
        return r

    def handle_401(self, r, **kwargs):
        # The request sent again goes through the adapter, not the session, so this hook doesn't run for it.
        if r.status_code != 401:
            return r

        tokens = self.refresh() or self.login()
        self.save(tokens)

        r.content  # noqa: B018 - read the body to release the connection.
        r.close()
        prepared = r.request.copy()
        prepared.headers["Authorization"] = f"Bearer {tokens['access_token']}"
        retry = r.connection.send(prepared, **kwargs)
        retry.history.append(r)
        retry.request = prepared
        return retry

    def refresh(self) -> dict | None:
        cached = self.load()
        if refresh_token := cached.get("refresh_token"):
            try:
                return {**cached, **self.oidc.refresh(refresh_token)}
            except OIDCError:
                pass

        return None

    def login(self) -> dict:
        device = self.oidc.device_authorization()
        url = device.get("verification_uri_complete") or device["verification_uri"]
        print(f"To log in, visit {url} and check the code {device['user_code']}", file=self.output)
        interval = device.get("interval", 5)
        while True:
            self.sleep(interval)
            try:
                return self.oidc.device_token(device["device_code"])
            except OIDCError as e:
                if e.error == "slow_down":
                    interval += 5
                elif e.error != "authorization_pending":
                    raise

    def load(self) -> dict:
        try:
            return json.loads(self.cache_path.read_text())
        except (OSError, ValueError):
            return {}

    def save(self, tokens: dict) -> None:
        """Write the tokens readable only by the user: they are as good as a password."""
        # Expire 30 seconds early, so a token doesn't expire on its way to the API.
        tokens = {**tokens, "expires_at": self.clock() + tokens.get("expires_in", 0) - 30}
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.touch(mode=0o600)
        self.cache_path.write_text(json.dumps(tokens))


def get_arg_type(arg, default=str):
    """OpenAPI data type to arg type."""
    return {
        "boolean": bool,
        "integer": int,
        "number": float,
        "string": str,
    }.get(arg, default)


def get_openapi_schema(session):
    """Get and parse the OpenAPI schema from the API."""
    # Only verify the certificate for the OpenAPI schema when
    # running in production.
    verify = session.origin == DEFAULT_API_URL
    response = session.get("/api/openapi.json", verify=verify)

    return response.json()


def call_api(session, method, path, args, keys):
    """Make an API request with query parameters and request body."""
    values = bucket(args.items(), lambda a: keys.get(a[0]))
    values = defaultdict(dict, {k: dict(values[k]) for k in values})

    headers = {"Content-Type": "application/json"} if values["body"] else {}
    response = session.request(
        method.upper(),
        path.format(**values["path"]),
        params=values["query"],
        json=values["body"],
        headers=headers,
        verify=not args.get("no_verify", False),
    )

    return response.json()


def make_args_parser():
    epilog = dedent(f"""\
    environments:
      TARAMAIL_API_URL             URL of the API (default: {DEFAULT_API_URL})
      TARAMAIL_API_TOKEN           token from post_token, instead of logging in
      TARAMAIL_OIDC_DISCOVERY_URL  discovery URL of the provider to log in
                                   (default: {DEFAULT_OIDC_DISCOVERY_URL})
      TARAMAIL_OIDC_CLIENT_ID      client to log in as (default: {DEFAULT_OIDC_CLIENT_ID})

    Without a token, the first request that needs one logs in with a browser,
    and the tokens are cached in {get_token_cache_path()}. Inside the api
    container, no login is needed.
    """)
    args_parser = ArgumentParser(
        epilog=epilog,
        formatter_class=RawDescriptionHelpFormatter,
    )
    args_parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Do not verify the SSL certificate.",
    )
    args_parser.add_argument(
        "--output",
        type=FileType("w"),
        default=sys.stdout,
        help="output file (default: stdout)",
    )

    return args_parser


def add_parameter_args(command_parser, parameters):
    """Add query/path parameters to command parser."""
    keys = {}
    for param in parameters:
        keys[param["name"]] = param["in"]
        required = param.get("required", False)
        param_name = param["name"] if required else f"--{param['name']}"
        param_type = get_arg_type(param["schema"].get("type"))
        command_parser.add_argument(
            param_name,
            type=param_type,
            help=param["schema"].get("title"),
        )

    return keys


def add_body_args(command_parser, content_schema, required_fields):
    """Add request body properties to command parser."""
    keys = {}
    for prop_name, prop_details in content_schema.get("properties", {}).items():
        keys[prop_name] = "body"
        required = prop_name in required_fields
        arg_name = prop_name if required else f"--{prop_name}"
        arg_default = prop_details.get("default")
        arg_type = get_arg_type(prop_details.get("type"))

        kwargs = {}
        types = [prop_details.get("type")] + [s.get("type") for s in prop_details.get("anyOf", [])]
        if "array" in types:
            kwargs["nargs"] = "*"
        elif arg_type is bool:
            if arg_default:
                arg_name = arg_name.replace(prop_name, f"no_{prop_name}")
                kwargs["action"] = "store_false"
            else:
                kwargs["action"] = "store_true"
        else:
            kwargs["type"] = arg_type

        if not required:
            arg_name = arg_name.replace("_", "-")
            kwargs["dest"] = prop_name

        command_parser.add_argument(
            arg_name,
            default=arg_default,
            help=prop_details.get("title"),
            **kwargs,
        )

    return keys


def resolve_schema_ref(schema, content_schema):
    """Resolve $ref in schema to actual schema definition."""
    if ref := content_schema.get("$ref"):
        return only(lookup(schema, *ref.split("/")[1:]))
    return content_schema


def add_command_args(args_parser, schema):
    command = args_parser.add_subparsers(dest="command")

    for path, methods in schema.get("paths", {}).items():
        for method, details in methods.items():
            if method == "head":
                continue

            default_name = f"{method}_{path.strip('/').replace('/', '_')}"
            command_name = details.get("operationId", default_name)
            command_parser = command.add_parser(
                command_name,
                help=details.get("summary", "No summary available"),
            )

            keys = add_parameter_args(command_parser, details.get("parameters", []))

            if content_schema := only(lookup(details, "requestBody", "content", "application/json", "schema")):
                content_schema = resolve_schema_ref(schema, content_schema)
                required_fields = content_schema.get("required", [])
                keys.update(add_body_args(command_parser, content_schema, required_fields))

            command_parser.set_defaults(
                func=lambda session, args, m=method, p=path, keys=keys: call_api(session, m, p, args, keys),
            )

    return args_parser


def main(argv=None):
    """Entry point to the taramail command-line interface."""
    api_url = os.getenv("TARAMAIL_API_URL", DEFAULT_API_URL)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    parser = make_args_parser()
    session = HTTPSession(api_url)
    if api_token := os.getenv("TARAMAIL_API_TOKEN"):
        session.headers["Authorization"] = f"Bearer {api_token}"
    else:
        oidc = OIDCClient(
            discovery_url=os.getenv("TARAMAIL_OIDC_DISCOVERY_URL", DEFAULT_OIDC_DISCOVERY_URL),
            client_id=os.getenv("TARAMAIL_OIDC_CLIENT_ID", DEFAULT_OIDC_CLIENT_ID),
        )
        session.auth = OAuthDeviceAuth(oidc, get_token_cache_path())

    try:
        schema = get_openapi_schema(session)
    except (RequestException, OIDCError) as e:
        parser.error(e)

    parser = add_command_args(parser, schema)
    args = parser.parse_args(argv)
    try:
        data = args.func(session, vars(args))
    except AttributeError:
        parser.print_usage()
        sys.exit(2)
    except OIDCError as e:
        parser.error(e)
    except RequestException as e:
        message = e.response.json()
        parser.error(message.get('detail') or message['error'])

    output = json.dumps(data, indent=2)
    args.output.write(output)
