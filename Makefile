# Licensing server 0.2.0
VERSION ?= 0.2.0
SQLITE_DB ?= $(CURDIR)/data/licensing.db
BACKUP_DIR ?= $(CURDIR)/backups
LOCAL_SINGLE_NODE_ENV ?= $(CURDIR)/.env.single-node
LOCAL_SINGLE_NODE_DIR ?= $(CURDIR)/runtime/single-node

.PHONY: build build-web run check-config test vet docker backup restore-verify migrate audit-verify

## build: frontend (npm) + backend binary ./licensing-server
build: build-web
	go build -trimpath -ldflags "-s -w -X main.buildVersion=$(VERSION)" -o licensing-server ./cmd/

build-web:
	npm ci --no-audit --no-fund && npm run build

build-backend:
	go build -trimpath -ldflags "-s -w -X main.buildVersion=$(VERSION)" -o licensing-server ./cmd/

run: build-backend
	./licensing-server server

check-config:
	go run ./cmd/ check-config

test:
	go test ./...

vet:
	go vet ./...

docker:
	docker build --build-arg VERSION=$(VERSION) -t licensing-server:$(VERSION) .

docker-distribution:
	docker build --build-arg VERSION=$(VERSION) --build-arg GO_BUILD_TAGS=distribution -t licensing-server:distribution .

run-distribution:
	go run -tags distribution ./cmd/ server

build-distribution:
	go build -tags distribution -trimpath -ldflags "-s -w -X main.buildVersion=$(VERSION)" -o licensing-server ./cmd/

## Migrations are runtime DDL versioned in code (schema_version table);
## there is no external migrator. See migrations/README.md.
migrate:
	go run ./cmd/ migrate --db "$(SQLITE_DB)"

backup:
	go run ./cmd/ backup --db "$(SQLITE_DB)" --out "$(BACKUP_DIR)"

# Usage: make restore-verify BACKUP_DIR_PATH=backups/licensing-backup-<ts>
restore-verify:
	go run ./cmd/ restore --from "$(BACKUP_DIR_PATH)" --db "$(SQLITE_DB)" --verify-only

audit-verify:
	go run ./cmd/ audit-verify

fingerprint-keygen:
	go build -ldflags "-s -w" -o device-keygen ./cmd/device-keygen

single-node-prepare:
	LOCAL_SINGLE_NODE_ENV="$(LOCAL_SINGLE_NODE_ENV)" LOCAL_SINGLE_NODE_DIR="$(LOCAL_SINGLE_NODE_DIR)" scripts/local_single_node_setup.sh

single-node-check:
	GOCACHE="$(LOCAL_SINGLE_NODE_DIR)/go-build-cache" LICENSE_SERVER_ENV_FILE="$(LOCAL_SINGLE_NODE_ENV)" go run ./cmd/ check-config

single-node-run:
	GOCACHE="$(LOCAL_SINGLE_NODE_DIR)/go-build-cache" LICENSE_SERVER_ENV_FILE="$(LOCAL_SINGLE_NODE_ENV)" go run ./cmd/ server

single-node-backup:
	LICENSE_SERVER_ENV_FILE="$(LOCAL_SINGLE_NODE_ENV)" LICENSE_SERVER_BACKUP_MARKER_FILE="$(LOCAL_SINGLE_NODE_DIR)/backups/latest.json" go run ./cmd/ backup --db "$(LOCAL_SINGLE_NODE_DIR)/data/licensing.db" --out "$(LOCAL_SINGLE_NODE_DIR)/backups"
