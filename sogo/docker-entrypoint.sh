#!/bin/bash

echo "$TZ" > /etc/timezone

exec "$@"
