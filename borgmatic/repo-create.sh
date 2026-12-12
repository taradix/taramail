#!/bin/sh
if [ -z "${BORG_PASSPHRASE:-}" ]; then
    echo "BORG_PASSPHRASE is empty, so no repository is created" >&2
    exit 1
fi
exec borgmatic repo-create --encryption repokey-blake2
