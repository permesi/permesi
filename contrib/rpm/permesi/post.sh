#!/bin/sh
set -e

# The service runs as this account and never as root. Removing the package keeps it.
if ! getent group permesi >/dev/null; then
  groupadd --system permesi
fi
if ! getent passwd permesi >/dev/null; then
  useradd --system --gid permesi --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin permesi
fi
# Its OpenBao Agent, if one runs here, has a user of its own. The service must not read that key.
if ! getent group openbao-agent-permesi >/dev/null; then
  groupadd --system openbao-agent-permesi
fi
if ! getent passwd openbao-agent-permesi >/dev/null; then
  useradd --system --gid openbao-agent-permesi --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin openbao-agent-permesi
fi

# The service reads its CA files here, and nobody else needs to.
mkdir -p /etc/permesi
chown root:permesi /etc/permesi
chmod 0750 /etc/permesi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

# $1 is the number of installed copies after the transaction: 1 on installation, 2+ on update.
if [ "$1" = "1" ]; then
  echo "Permesi installed."
  echo "Copy /usr/share/doc/permesi/permesi.env.example to /etc/permesi/permesi.env and edit it."
  echo "Then run: systemctl enable --now permesi.service"
else
  # Not restarted here: a release can need its SQL before the new version starts.
  echo "Permesi updated. Follow the release notes, then run: systemctl restart permesi.service"
fi
