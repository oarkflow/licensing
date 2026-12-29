# systemd Deployment

```bash
# Binary + user + directories
install -o root -g root -m 0755 licensing-server /usr/local/bin/licensing-server
id licensing || useradd --system --home /var/lib/licensing --shell /usr/sbin/nologin licensing
install -d -o licensing -g licensing -m 0700 /var/lib/licensing /var/backups/licensing
install -d -o root -g root -m 0755 /etc/licensing
# /etc/licensing/licensing.env: operator config (TLS paths, proxy flags, keys).
# Default bind is loopback 127.0.0.1:6601; non-loopback requires TLS or
# LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true.

install -m 0644 deploy/systemd/licensing.service /etc/systemd/system/
install -m 0644 deploy/systemd/licensing-backup.service /etc/systemd/system/
install -m 0644 deploy/systemd/licensing-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now licensing.service licensing-backup.timer
```

Backups use the built-in CLI (no external script):
`licensing-server backup --db /var/lib/licensing/licensing.db --audit-db /var/lib/licensing/audit.db --out /var/backups/licensing`.
Restore drill: `licensing-server restore --from <backup-dir> --db <path> --verify-only`,
then with the service stopped and `--force` for a real restore.
