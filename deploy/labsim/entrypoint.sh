#!/bin/bash
set -e
# Platform key (public half only, mounted read-only from secrets/)
install -d -m 700 -o soar -g soar /home/soar/.ssh
if [ -f /keys/labsim_ed25519.pub ]; then
  install -m 600 -o soar -g soar /keys/labsim_ed25519.pub /home/soar/.ssh/authorized_keys
else
  echo "[labsim] /keys/labsim_ed25519.pub missing: run deploy/labsim/make-key.sh" >&2
fi
ssh-keygen -A >/dev/null
# UFW: allow SSH (the platform's management channel), deny nothing else yet.
ufw --force reset >/dev/null 2>&1 || true
ufw default allow incoming >/dev/null
ufw allow 22/tcp >/dev/null
ufw --force enable
# A long-running process the kill_process primitive can target
( exec -a lab-miner sleep infinity ) &
echo "[labsim] ready: $(hostname) $(hostname -i)"
exec /usr/sbin/sshd -D -e
