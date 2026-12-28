set shell := ["bash", "-euo", "pipefail", "-c"]

export DATABASE_URL := env("DATABASE_URL", "postgres://notes:notes@localhost:5432/notes")
export JWT_PUBLIC_KEY_PATH := env("JWT_PUBLIC_KEY_PATH", "dev/keys/jwt-dev-public.pem")

api := env("NOTES_API", "http://localhost:8080")

# List recipes
default:
    @just --list

# Build and start Postgres + the API in Docker (http://localhost:8080)
up:
    docker compose up --build -d --wait api
    @echo "API on {{api}} (docs: {{api}}/docs); try: just demo"

# Stop containers (keeps data)
down:
    docker compose down

# Stop containers and delete all data volumes
nuke:
    docker compose down -v

# Start only Postgres (for running the API or tests on the host)
db:
    docker compose up -d --wait db

# Run the API on the host against the compose Postgres
run: db
    cargo run --bin notes-service

# CI entry point: format check, lint and the full test suite, all inside Docker
# on the compose network. Needs nothing on the host but Docker and just.
ci:
    docker compose --profile test run --rm test bash -c "rustup component add rustfmt clippy >/dev/null 2>&1; cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked"

# Run the test suite inside Docker against the compose Postgres
test *args:
    docker compose --profile test run --rm test cargo test --locked {{args}}

# Long property-test run: many more random cases for the model, junk-input and
# pure-function properties (default 32-256 each under `just test`)
fuzz cases="5000":
    docker compose --profile test run --rm -e PROPTEST_CASES={{cases}} test cargo test --locked --release --lib properties
    docker compose --profile test run --rm -e PROPTEST_CASES={{cases}} test cargo test --locked --release --test junk_input --test token_properties
    docker compose --profile test run --rm -e PROPTEST_CASES=$(( {{cases}} / 20 )) test cargo test --locked --release --test model

# Run the test suite on the host against the compose Postgres (faster iteration)
test-local *args: db
    cargo test {{args}}

# Regenerate the committed openapi.json from the code (a test fails if it is stale)
openapi:
    UPDATE_OPENAPI=1 cargo test -q --test openapi

# Mint a dev token, e.g. `just token alice --team platform --perm notes:share`
token *args:
    @cargo run -q --bin mint-token -- {{args}}

# Regenerate the example tokens in dev/tokens (valid for one year)
tokens:
    cargo run -q --bin mint-token -- alice --team platform --perm notes:share --ttl 31536000 > dev/tokens/alice.jwt
    cargo run -q --bin mint-token -- bob   --team platform --team ops           --ttl 31536000 > dev/tokens/bob.jwt
    cargo run -q --bin mint-token -- carol --team ops                           --ttl 31536000 > dev/tokens/carol.jwt
    cargo run -q --bin mint-token -- dave  --team research                      --ttl 31536000 > dev/tokens/dave.jwt

# Regenerate the dev signing keypair (invalidates dev/tokens; run `just tokens` after)
keys:
    openssl genpkey -algorithm ed25519 -out dev/keys/jwt-dev-private.pem
    openssl pkey -in dev/keys/jwt-dev-private.pem -pubout -out dev/keys/jwt-dev-public.pem

# Walk through the main flows against a running API (`just up` first)
demo:
    API={{api}} ./dev/demo.sh
