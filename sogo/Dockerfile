FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS supercronic
# renovate: datasource=github-releases depName=aptible/supercronic
ARG SUPERCRONIC_VERSION=v0.2.52
RUN CGO_ENABLED=0 go install github.com/aptible/supercronic@$SUPERCRONIC_VERSION

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# Links the ghcr package to the repository.
LABEL org.opencontainers.image.source=https://github.com/taradix/taramail

ARG DEBIAN_FRONTEND=noninteractive
ARG SOGO_DEBIAN_REPOSITORY=https://www.axis.cz/linux/debian
ENV LC_ALL=C

# Prerequisites
RUN echo "Building from repository $SOGO_DEBIAN_REPOSITORY" \
  && apt-get update && apt-get install -y --no-install-recommends \
  apt-transport-https \
  ca-certificates \
  gnupg \
  mariadb-client \
  rsync \
  dirmngr \
  wget \
  && wget https://www.axis.cz/linux/debian/axis-archive-keyring.deb -O /tmp/axis-archive-keyring.deb \
  && dpkg-deb --fsys-tarfile /tmp/axis-archive-keyring.deb \
    | tar -xO ./etc/apt/trusted.gpg.d/axis-archive-keyring.gpg > /usr/share/keyrings/axis-archive-keyring.gpg \
  && rm /tmp/axis-archive-keyring.deb \
  && . /etc/os-release \
  && echo "deb [signed-by=/usr/share/keyrings/axis-archive-keyring.gpg] ${SOGO_DEBIAN_REPOSITORY} ${VERSION_CODENAME} sogo-v5" > /etc/apt/sources.list.d/sogo.list \
  # Pinned before the package creates it: dovecot gives this gid read access to the cron credentials.
  && groupadd --system --gid 999 sogo \
  && useradd --system --uid 999 --gid sogo --home-dir /var/lib/sogo --shell /usr/sbin/nologin sogo \
  && apt-get update && apt-get install -y --no-install-recommends \
    sogo \
    sogo-activesync \
  && apt-get purge -y wget \
  && apt-get autoclean \
  && rm -rf /var/lib/apt/lists/* \
  && touch /etc/default/locale \
  && sed -i "s|var UserLogoffPath = '';|var UserLogoffPath = '/sso/logout';|" /usr/lib/*/GNUstep/SOGo/Templates/UIxPageFrame.wox \
  && grep -q "var UserLogoffPath = '/sso/logout';" /usr/lib/*/GNUstep/SOGo/Templates/UIxPageFrame.wox

COPY bootstrap-sogo.sh \
  /

COPY --from=supercronic /go/bin/supercronic /usr/local/bin/
COPY crontab /etc/crontab
COPY docker-entrypoint.sh /
ENTRYPOINT ["/docker-entrypoint.sh"]

CMD ["/bootstrap-sogo.sh"]
