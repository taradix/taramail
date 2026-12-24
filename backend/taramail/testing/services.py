"""Service fixtures."""

import json
import os
from functools import partial
from hashlib import sha256
from subprocess import CalledProcessError
from uuid import uuid4

import pytest
from pytest_xdocker.compose import ComposeServer, PullPolicy
from pytest_xdocker.docker import docker
from pytest_xdocker.network import get_open_subnet
from pytest_xdocker.retry import retry

from taramail.http import HTTPSession


@pytest.fixture(scope="session")
def env_vars(request):
    """Environment variables for the services.

    Static because they are persisted in volumes, e.g. mysql-vol-1.
    """
    # A project per checkout, so test runs don't take over each other's containers.
    project = f"taramail-test-{sha256(str(request.config.rootpath).encode()).hexdigest()[:8]}"
    return {
        "COMPOSE_PROJECT_NAME": project,
        "DBDRIVER": "mysql",
        "DBNAME": "test",
        "DBUSER": "test",
        "DBPASS": "test",
        "DBROOT": "test",
        "SKIP_FTS": "y",
        "REDIS_PASSWORD": "test",
        "BORG_PASSPHRASE": "test",
        "SERVER_HOSTNAME": "test.local",
        "EXTERNAL_RELAY_IPS": "192.0.2.1",
        "CERT_SELF_SIGNED": "1",
        "CERT_RELOAD_INTERVAL": "1",
        "MEMCACHED_ARGS": "-vv",
        "UNBOUND_CONF": "unbound.test.conf",
        "OIDC_DISCOVERY_URL": "http://id.test.local/.well-known/openid-configuration",
        "OIDC_CLIENT_ID": "mail",
        "OIDC_CLIENT_SECRET": "test",
        # Not persisted: the services write their addresses at each start. A
        # subnet of its own, so the tests don't clash with other stacks.
        "IPV4_NETWORK": str(get_open_subnet(network=f"{project}_default").network_address).rsplit(".", 1)[0],
    }


@pytest.fixture(scope="session")
def env_file(env_vars, request):
    """Environment file containing `env_vars`.

    Cached for troubleshooting purposes.
    """
    env_file = request.config.cache.makedir("taramail") / "env"
    with env_file.open("w") as f:
        for k, v in env_vars.items():
            f.write(f"{k}={v}\n")

    return env_file


@pytest.fixture(scope="session")
def compose_server(env_file, process, request):
    """Compose server built from source, or for the prebuilt images tagged IMAGE_TAG."""
    image_tag = os.environ.get("IMAGE_TAG")
    return partial(
        ComposeServer,
        env_file=env_file,
        compose_files=[request.config.rootpath.parent / "compose.yml"],
        build=not image_tag,
        pull=PullPolicy.MISSING if image_tag else None,
        process=process,
    )


@pytest.fixture(scope="session")
def api_service(compose_server):
    """API service fixture."""
    server = compose_server("Application startup complete")
    with server.run("api") as service:
        yield service


@pytest.fixture(scope="session")
def api_session(api_service):
    """API HTTP session to the service fixture, with a token from the CLI inside the container."""
    post_token = docker.exec_(api_service.name).with_command("taramail", "post_token", f"test-{uuid4()}")
    token = json.loads(retry(post_token.execute).catching(CalledProcessError))["token"]
    session = HTTPSession(f"http://{api_service.ip}/")
    session.headers["Authorization"] = f"Bearer {token}"
    return session


@pytest.fixture(scope="session")
def borgmatic_service(compose_server, dovecot_service, mysql_service):
    """Borgmatic service fixture, backing up to the borgmatic-repository volume."""
    server = compose_server("crond: crond")
    with server.run("borgmatic") as service:
        yield service


@pytest.fixture(scope="session")
def certbot_service(compose_server):
    """Certbot service fixture."""
    server = compose_server("Ready")
    with server.run("certbot") as service:
        yield service


@pytest.fixture(scope="session")
def clamd_service(compose_server):
    """Clamd service fixture."""
    server = compose_server("socket found, clamd started")
    with server.run("clamd") as service:
        yield service


@pytest.fixture(scope="session")
def dockerapi_service(compose_server):
    """Dockerapi service fixture."""
    server = compose_server("Application startup complete")
    with server.run("dockerapi") as service:
        yield service


@pytest.fixture(scope="session")
def dockerapi_session(dockerapi_service):
    """Dockerapi HTTP session to the service fixture."""
    return HTTPSession(f"http://{dockerapi_service.ip}/")


@pytest.fixture(scope="session")
def dovecot_service(compose_server, certbot_service):
    """Dovecot service fixture."""
    server = compose_server("starting up for")
    with server.run("dovecot") as service:
        yield service


@pytest.fixture(scope="session")
def memcached_service(compose_server):
    """Memcached service fixture."""
    server = compose_server("server listening")
    with server.run("memcached") as service:
        yield service


@pytest.fixture(scope="session")
def mysql_service(compose_server):
    """MySQL service fixture."""
    server = compose_server("mariadbd: ready for connections")
    with server.run("mysql") as service:
        yield service


@pytest.fixture(scope="session")
def postfix_service(compose_server):
    """Postfix service fixture."""
    server = compose_server("starting the Postfix mail system")
    with server.run("postfix") as service:
        yield service


@pytest.fixture(scope="session")
def redis_service(compose_server):
    """Redis service fixture."""
    server = compose_server("Ready to accept connections tcp")
    with server.run("redis") as service:
        yield service


@pytest.fixture(scope="session")
def redis_client(redis_service, env_vars):
    """Redis client to the service fixture."""
    from redis import StrictRedis

    return StrictRedis(
        host=redis_service.ip,
        port=6379,
        decode_responses=True,
        db=0,
        password=env_vars["REDIS_PASSWORD"],
    )


@pytest.fixture(scope="session")
def rspamd_service(redis_service, compose_server):
    """Rspamd service fixture."""
    server = compose_server("listening for control commands")
    with server.run("rspamd") as service:
        yield service


@pytest.fixture(scope="session")
def sogo_service(redis_service, compose_server):
    """SOGo service fixture."""
    server = compose_server("notified the watchdog that we are ready")
    with server.run("sogo") as service:
        yield service


@pytest.fixture(scope="session")
def unbound_service(compose_server):
    """Unbound service fixture."""
    server = compose_server("start of service")
    with server.run("unbound") as service:
        yield service


@pytest.fixture(scope="session")
def nginx_service(compose_server):
    """Nginx service fixture."""
    server = compose_server("start worker process")
    with server.run("nginx") as service:
        yield service


@pytest.fixture(scope="session")
def nginx_session(nginx_service):
    """Nginx HTTP session to the service fixture, over the self-signed dev cert."""
    session = HTTPSession(f"https://{nginx_service.ip}/")
    session.verify = False
    return session
