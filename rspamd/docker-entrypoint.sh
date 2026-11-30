#!/bin/bash

echo ${IPV4_NETWORK}.0/24 > /etc/rspamd/custom/mail_networks.map

DOVECOT_V4=
until [[ ! -z ${DOVECOT_V4} ]]; do
  DOVECOT_V4=$(dig a taramail-dovecot +short)
  [[ ! -z ${DOVECOT_V4} ]] && break;
  echo "Waiting for Dovecot..."
  sleep 3
done
echo ${DOVECOT_V4}/32 > /etc/rspamd/custom/dovecot_trusted.map

RSPAMD_V4=
until [[ ! -z ${RSPAMD_V4} ]]; do
  RSPAMD_V4=$(dig a taramail-rspamd +short)
  [[ ! -z ${RSPAMD_V4} ]] && break;
  echo "Waiting for Rspamd..."
  sleep 3
done
echo ${RSPAMD_V4}/32 > /etc/rspamd/custom/rspamd_trusted.map

cat <<EOF > /etc/rspamd/local.d/redis.conf
servers = "taramail-redis:6379";
password = "${REDIS_PASSWORD}";
timeout = 10;
EOF
until [[ $(redis-cli -h taramail-redis -a ${REDIS_PASSWORD} --no-auth-warning PING) == "PONG" ]]; do
  echo "Waiting for Redis..."
  sleep 2
done

# Trust external relays (e.g. taramx): take the sender IP/HELO from the
# Received header they add, so SPF, RBL and reputation see the real sender.
if [[ -n ${EXTERNAL_RELAY_IPS} ]]; then
  cat <<EOF > /etc/rspamd/local.d/external_relay.conf
enabled = true;
rules {
  EXTERNAL_RELAY {
    strategy = "ip_map";
    ip_map = [$(printf '"%s",' ${EXTERNAL_RELAY_IPS//,/ })];
    # Run before every prefilter in rspamd.local.lua, which go up to 20,
    # so they all see the sender's IP.
    priority = 21;
  }
}
EOF
else
  rm -f /etc/rspamd/local.d/external_relay.conf
fi

# Provide additional lua modules
chmod 755 /var/lib/rspamd
chown -R _rspamd:_rspamd /var/lib/rspamd

exec "$@"
