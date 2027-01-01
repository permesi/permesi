#!/bin/sh
set -e

# The service runs as this account and never as root. Removing the package keeps it.
if ! getent group genesis >/dev/null; then
  groupadd --system genesis
fi
if ! getent passwd genesis >/dev/null; then
  useradd --system --gid genesis --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin genesis
fi
# Its OpenBao Agent, if one runs here, has a user of its own. The service must not read that key.
if ! getent group openbao-agent-genesis >/dev/null; then
  groupadd --system openbao-agent-genesis
fi
if ! getent passwd openbao-agent-genesis >/dev/null; then
  useradd --system --gid openbao-agent-genesis --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin openbao-agent-genesis
fi

# The service reads its CA files here, and nobody else needs to.
mkdir -p /etc/genesis
chown root:genesis /etc/genesis
chmod 0750 /etc/genesis

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

# $1 is the number of installed copies after the transaction: 1 on installation, 2+ on update.
if [ "$1" = "1" ]; then
  echo "Genesis installed."
  echo "Copy /usr/share/doc/genesis/genesis.env.example to /etc/genesis/genesis.env and edit it."
  echo "Then run: systemctl enable --now genesis.service"
else
  # Not restarted here: a release can need its SQL before the new version starts.
  echo "Genesis updated. Follow the release notes, then run: systemctl restart genesis.service"
fi
