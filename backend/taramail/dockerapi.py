import json
import logging
import os
from contextlib import asynccontextmanager

import aiodocker
from aiodocker.containers import DockerContainer
from attrs import define, field
from fastapi import (
    FastAPI,
    Request,
    Response,
)
from fastapi.responses import JSONResponse
from prometheus_client import (
    REGISTRY,
    generate_latest,
)
from prometheus_fastapi_instrumentator import Instrumentator

logger = logging.getLogger(__name__)


class DockerapiError(Exception):
    """Base exception for dockerapi errors."""


class DockerapiNotFoundError(DockerapiError):
    """Raised when a dockerapi service or action is not found."""


@define(frozen=True)
class DockerapiService:

    name: str
    containers: list[DockerContainer] = field(factory=list)

    ALLOWED_ACTIONS = frozenset({"show", "restart"})

    async def call(self, action: str) -> None:
        if action not in self.ALLOWED_ACTIONS:
            raise DockerapiNotFoundError(f"Action not allowed: {action}")
        for container in self.containers:
            await getattr(container, action)()


@define(frozen=True)
class Dockerapi:

    docker = field()
    project = field()

    @classmethod
    def from_url(cls, url: str, project: str) -> Dockerapi:
        docker = aiodocker.Docker(url=url)
        return cls(docker, project)

    async def close(self) -> None:
        await self.docker.close()

    async def get_services(self):
        services = {}
        filters = json.dumps({
            "label": [
                f"com.docker.compose.project={self.project}",
            ],
        })
        for container in await self.docker.containers.list(all=True, filters=filters):
            info = await container.show()
            name = info["Config"]["Labels"]["com.docker.compose.service"]
            services.setdefault(name, DockerapiService(name))
            services[name].containers.append(container)

        return services.values()

    async def get_service(self, name: str):
        filters = json.dumps({
            "label": [
                f"com.docker.compose.project={self.project}",
                f"com.docker.compose.service={name}",
            ],
        })
        containers = await self.docker.containers.list(all=True, filters=filters)
        if not containers:
            raise DockerapiNotFoundError(f"Service not found: {name}")

        return DockerapiService(name, containers)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.dockerapi = Dockerapi.from_url(
        "unix:///var/run/docker.sock",
        os.environ["COMPOSE_PROJECT_NAME"],
    )

    yield

    await app.state.dockerapi.close()


app = FastAPI(lifespan=lifespan)


@app.get("/services")
async def get_services():
    services = [
        {
            "name": s.name,
            "containers": [c.id for c in s.containers],
        }
        for s in await app.state.dockerapi.get_services()
    ]
    return JSONResponse(services)


@app.get("/services/{name}")
async def get_service(name: str):
    service = await app.state.dockerapi.get_service(name)

    return JSONResponse({
        "name": service.name,
        "containers": [c.id for c in service.containers],
    })


@app.post("/services/{name}/{action}")
async def post_service_action(name: str, action: str):
    service = await app.state.dockerapi.get_service(name)
    await service.call(action)

    return JSONResponse({"message": "action completed successfully"})


error_handlers = {
    DockerapiNotFoundError: 404,
}

def create_error_handler(exc_class, status_code):
    async def error_handler(request: Request, exc: Exception):
        logger.warning(f"{exc_class.__name__} at {request.url}: {exc}")
        return JSONResponse(
            status_code=status_code,
            content={"message": exc_class.__name__, "detail": str(exc)},
        )
    return error_handler

for exc_type, status in error_handlers.items():
    app.exception_handler(exc_type)(create_error_handler(exc_type, status))


@app.exception_handler(Exception)
async def exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception at {request.url}")
    return JSONResponse(
        status_code=500,
        content={"message": "Unhandled exception"},
    )


Instrumentator(
    should_group_status_codes=True,
    should_ignore_untemplated=True,
    excluded_handlers=["/metrics"],
).instrument(app)

@app.get("/metrics")
def metrics():
    return Response(content=generate_latest(REGISTRY), media_type="text/plain")
