#!/bin/sh
# Reload nginx when taracert replaces the certificate on the shared volume,
# so signalling a reload never needs the Docker socket. Backgrounded by the
# stock nginx entrypoint; reparents to the nginx master once it execs.
cert=${CERT_RELOAD_FILE:-/etc/letsencrypt/live/fullchain.pem}
interval=${CERT_RELOAD_INTERVAL:-300}

watch_cert() {
    last=$(md5sum "$cert" 2>/dev/null)
    while sleep "$interval"; do
        now=$(md5sum "$cert" 2>/dev/null)
        [ "$now" = "$last" ] && continue
        last=$now
        nginx -s reload
    done
}

watch_cert &
