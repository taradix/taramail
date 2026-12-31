FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS supercronic
# renovate: datasource=github-releases depName=aptible/supercronic
ARG SUPERCRONIC_VERSION=v0.2.52
RUN CGO_ENABLED=0 go install github.com/aptible/supercronic@$SUPERCRONIC_VERSION

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# Links the ghcr package to the repository.
LABEL org.opencontainers.image.source=https://github.com/taradix/taramail

ARG DEBIAN_FRONTEND=noninteractive
ENV LC_ALL C

# Add groups and users before installing Postfix to not break compatibility
RUN groupadd -g 102 postfix \
  && groupadd -g 103 postdrop \
  && useradd -g postfix -u 101 -d /var/spool/postfix -s /usr/sbin/nologin postfix \
  && apt-get update && apt-get install -y --no-install-recommends \
	ca-certificates \
	curl \
  	dnsutils \
	libsasl2-modules \
  	mariadb-client \
	perl \
	postfix \
	postfix-mysql \
	postfix-pcre \
  	tzdata \
	&& rm -rf /var/lib/apt/lists/* \
	&& touch /etc/default/locale \
  && printf '#!/bin/bash\n/usr/sbin/postconf -c /opt/postfix/conf "$@"' > /usr/local/sbin/postconf \
  && chmod +x /usr/local/sbin/postconf

COPY --from=supercronic /go/bin/supercronic /usr/local/bin/

COPY postfix.sh \
  /opt/
COPY crontab /etc/crontab
COPY rspamd-pipe-ham \
  rspamd-pipe-spam \
  /usr/local/bin/

RUN rm -rf /tmp/* /var/tmp/*

EXPOSE 588

HEALTHCHECK \
  --start-period=10s \
  --interval=10s \
  --timeout=5s \
  CMD ! /usr/lib/postfix/sbin/master -t

CMD ["/opt/postfix.sh"]
