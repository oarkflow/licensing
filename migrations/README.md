# Migrations

One story (0.2.0): schema migrations are **runtime DDL versioned in code**
(`pkg/licensing/store_migrate.go`, `schema_version` table, current
version **2**). They are additive and idempotent and run at startup, or
explicitly via:

```bash
licensing-server migrate --db /path/to/licensing.db
```

Take a backup first (`licensing-server backup --db <path> --out <dir>`).
A database with a schema version newer than the binary is refused.

The `.sql` files in this directory are historical records of changes that
are also in the runtime DDL; they are **not** applied by any tool and no
external `migrator` binary is required or supported. `migrate.json` is
deprecated for the same reason. Seeds under `seeds/` are optional sample
data to apply manually with sqlite3 if wanted.
