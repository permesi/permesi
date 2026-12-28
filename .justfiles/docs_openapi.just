# ----------------------
# ----------------------
# Documentation (Redoc)
# ----------------------

docs:
    mkdir -p docs/redoc
    cp apps/web/public/logo.svg docs/redoc/logo.svg
    cp docs/openapi/*.json docs/redoc/
    @echo "Redoc generated at docs/redoc/index.html"

docs-clean:
    rm -f docs/redoc/*.json

# ----------------------
# OpenAPI spec generation
# ----------------------

openapi: openapi-permesi openapi-genesis

# Check generated contracts without changing tracked artifacts.
openapi-check:
  ./scripts/check-openapi

openapi-permesi:
  mkdir -p docs/openapi
  cargo run --locked -p permesi --bin permesi-openapi > docs/openapi/permesi.json

openapi-genesis:
  mkdir -p docs/openapi
  cargo run --locked -p genesis --bin genesis-openapi > docs/openapi/genesis.json
