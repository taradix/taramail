FROM python:3.15.3-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS base
# Links the ghcr package to the repository.
LABEL org.opencontainers.image.source=https://github.com/taradix/taramail

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apk upgrade --no-cache \
    && pip uninstall -y pip

FROM base AS build

COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /uvx /bin/

RUN apk add --no-cache \
  build-base \
  libffi-dev \
  mariadb-connector-c-dev \
  pkgconf

WORKDIR /app

COPY uv.lock pyproject.toml ./
RUN uv sync --frozen --no-install-project

COPY . ./
RUN uv sync --frozen

FROM build AS docs

RUN uv sync --frozen --no-install-project --extra=docs --extra=test
RUN uv run sphinx-build -W -d build/doctrees docs build/html

FROM base AS runtime

EXPOSE 80

ENV PATH="/app/.venv/bin:$PATH"

RUN apk add --no-cache \
  mariadb-connector-c \
  nftables \
  py3-nftables

WORKDIR /app

COPY --from=build /app ./
COPY --from=docs /app/build/html ./docs/html
