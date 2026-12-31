#!/bin/bash

# Keeps the password off the mariadb command lines, which ps would show
export MYSQL_PWD="${DBPASS}"

# Wait for MySQL to warm-up
while ! mariadb-admin status --ssl=false --socket=/var/run/mysqld/mysqld.sock -u "${DBUSER}" --silent; do
  echo "Waiting for database to come up..."
  sleep 2
done

# Wait for the api to create _sogo_static_view, it also refreshes it on startup
while [[ -z $(mariadb --skip-ssl --socket=/var/run/mysqld/mysqld.sock -u "${DBUSER}" "${DBNAME}" -B -e "SELECT 'OK' FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = '_sogo_static_view'") ]]; do
  echo "Waiting for database initialization..."
  sleep 3
done

# Kept across restarts, which would otherwise end every webmail session
KEY_FILE=/etc/sogo/encryption.key
if [[ ! -s ${KEY_FILE} ]]; then
  # cat /dev/urandom seems to hang here occasionally and is not recommended anyway, better use openssl
  (umask 077; openssl rand -base64 16 | tr -dc _A-Z-a-z-0-9 > "${KEY_FILE}")
fi
RAND_PASS=$(<"${KEY_FILE}")

# Generate plist header with timezone data
mkdir -p /var/lib/sogo/GNUstep/Defaults/
cat <<EOF > /var/lib/sogo/GNUstep/Defaults/sogod.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//GNUstep//DTD plist 0.9//EN" "http://www.gnustep.org/plist-0_9.xml">
<plist version="0.9">
<dict>
    <key>OCSAclURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_acl</string>
    <key>SOGoIMAPServer</key>
    <string>imap://${IPV4_NETWORK}.250:143/?TLS=YES&amp;tlsVerifyMode=none</string>
    <key>SOGoSieveServer</key>
    <string>sieve://${IPV4_NETWORK}.250:4190/?TLS=YES&amp;tlsVerifyMode=none</string>
    <key>SOGoSMTPServer</key>
    <string>smtp://${IPV4_NETWORK}.253:588/?TLS=YES&amp;tlsVerifyMode=none</string>
    <key>SOGoTrustProxyAuthentication</key>
    <string>YES</string>
    <key>SOGoEncryptionKey</key>
    <string>${RAND_PASS}</string>
    <key>OCSAdminURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_admin</string>
    <key>OCSCacheFolderURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_cache_folder</string>
    <key>OCSEMailAlarmsFolderURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_alarms_folder</string>
    <key>OCSFolderInfoURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_folder_info</string>
    <key>OCSSessionsFolderURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_sessions_folder</string>
    <key>OCSStoreURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_store</string>
    <key>SOGoProfileURL</key>
    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/sogo_user_profile</string>
    <key>SOGoTimeZone</key>
    <string>${TZ}</string>
    <key>domains</key>
    <dict>
EOF

# Generate multi-domain setup
domains() {
  mariadb --skip-ssl --socket=/var/run/mysqld/mysqld.sock -u "${DBUSER}" "${DBNAME}" -e "SELECT domain, CASE gal WHEN '1' THEN 'YES' ELSE 'NO' END AS gal FROM domain;" -B -N
}
DOMAINS=$(domains)
while read -r line gal
  do
  echo "        <key>${line}</key>
        <dict>
            <key>SOGoMailDomain</key>
            <string>${line}</string>
            <key>SOGoUserSources</key>
            <array>
                <dict>
                    <key>MailFieldNames</key>
                    <array>
                        <string>aliases</string>
                        <string>ad_aliases</string>
                        <string>ext_acl</string>
                    </array>
                    <key>KindFieldName</key>
                    <string>kind</string>
                    <key>DomainFieldName</key>
                    <string>domain</string>
                    <key>MultipleBookingsFieldName</key>
                    <string>multiple_bookings</string>
                    <key>listRequiresDot</key>
                    <string>NO</string>
                    <key>canAuthenticate</key>
                    <string>YES</string>
                    <key>displayName</key>
                    <string>GAL ${line}</string>
                    <key>id</key>
                    <string>${line}</string>
                    <key>isAddressBook</key>
                    <string>${gal}</string>
                    <key>type</key>
                    <string>sql</string>
                    <key>userPasswordAlgorithm</key>
                    <string>BLF-CRYPT</string>
                    <key>prependPasswordScheme</key>
                    <string>YES</string>
                    <key>viewURL</key>
                    <string>mysql://${DBUSER}:${DBPASS}@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/${DBNAME}/_sogo_static_view</string>
                </dict>" >> /var/lib/sogo/GNUstep/Defaults/sogod.plist
  echo "            </array>
        </dict>" >> /var/lib/sogo/GNUstep/Defaults/sogod.plist
done < <([[ -n ${DOMAINS} ]] && echo "${DOMAINS}")

# Generate footer
echo '    </dict>
</dict>
</plist>' >> /var/lib/sogo/GNUstep/Defaults/sogod.plist

# Fix permissions
chown sogo:sogo -R /var/lib/sogo/
chmod 600 /var/lib/sogo/GNUstep/Defaults/sogod.plist

# Rsync web content from where the package installed it (multiarch path on trixie)
echo "Syncing web content with named volume"
SOGO_LIB=$(dpkg -L sogo | grep -m1 '/GNUstep/SOGo/WebServerResources$')
if [ -z "${SOGO_LIB}" ]; then
  echo "SOGo WebServerResources not found in the sogo package" >&2
  exit 1
fi
rsync -a --delete "$(dirname "${SOGO_LIB}")/." /sogo_web/

# Chown backup path
chown -R sogo:sogo /sogo_backup

# sogod runs as sogo and opens WOLogFile, the container stderr pipe that root owns
chown sogo /dev/stderr

# Restart when domains change, so the plist above is regenerated without
# the Docker socket: stopping sogod (PID 1) lets restart: always rerun this.
(
  while sleep "${SOGO_DOMAINS_INTERVAL:-60}"; do
    now=$(domains) || continue
    [[ "${now}" == "${DOMAINS}" ]] && continue
    kill 1
  done
) &

# Scheduled jobs, so running them never needs the Docker socket
if [[ ${MASTER} == y ]]; then
  supercronic -quiet -passthrough-logs -no-reap /etc/crontab &
fi

HOME=/var/lib/sogo exec setpriv --reuid=sogo --regid=sogo --init-groups /usr/sbin/sogod
