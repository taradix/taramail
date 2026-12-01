#!/bin/sh
# Trust X-Forwarded-For only from the NGINX_TRUSTED_PROXIES addresses or networks,
# separated by spaces or commas. Empty trusts no proxy.
set -eu

for proxy in $(echo "${NGINX_TRUSTED_PROXIES:-}" | tr ',' ' '); do
  echo "set_real_ip_from $proxy;"
done > /etc/nginx/trusted_proxies.conf
