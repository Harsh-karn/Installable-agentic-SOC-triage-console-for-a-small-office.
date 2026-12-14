#!/usr/bin/env bash
set -euo pipefail

USE_GPU=0
LOAD_SAMPLE="true"
for arg in "$@"; do
  case "$arg" in
    --gpu) USE_GPU=1 ;;
    --no-sample) LOAD_SAMPLE="false" ;;
    *)
      echo "Unknown option: $arg"
      echo "Usage: ./install.sh [--gpu] [--no-sample]"
      exit 1
      ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required but was not found on PATH." >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "Error: Docker Compose v2 ('docker compose') is required." >&2
  exit 1
fi

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex(24))"
  else
    od -An -tx1 -N24 /dev/urandom | tr -d ' \n'
  fi
}

if [ ! -f config.yaml ]; then
  cp config.example.yaml config.yaml
  echo "Created config.yaml from config.example.yaml."
fi

CREATED_ENV=0
GENERATED_ADMIN_PW=""
if [ ! -f .env ]; then
  CREATED_ENV=1
  PG_PW="$(gen_secret)"
  SESSION_SEC="$(gen_secret)"
  GENERATED_ADMIN_PW="$(gen_secret | cut -c1-16)"
  cat > .env <<EOF
APP_PORT=8000
POSTGRES_USER=triage
POSTGRES_PASSWORD=${PG_PW}
POSTGRES_DB=triage
DATABASE_URL=postgresql+psycopg://triage:${PG_PW}@db:5432/triage
SESSION_SECRET=${SESSION_SEC}
ADMIN_USERNAME=admin
ADMIN_PASSWORD=${GENERATED_ADMIN_PW}
LOAD_SAMPLE=${LOAD_SAMPLE}
LLM_BASE_URL=http://ollama:11434/v1
LLM_MODEL=qwen2.5:3b
LLM_API_KEY=ollama
EOF
  chmod 600 .env || true
  echo "Generated .env with random database, session, and admin secrets."
fi

COMPOSE_ARGS=(-f docker-compose.yml)
if [ "$USE_GPU" -eq 1 ]; then
  COMPOSE_ARGS+=(-f docker-compose.gpu.yml)
fi

echo "Building and starting SOC Triage Console containers..."
docker compose "${COMPOSE_ARGS[@]}" up -d --build

APP_PORT="$(grep -E '^APP_PORT=' .env | tail -n1 | cut -d= -f2- || true)"
APP_PORT="${APP_PORT:-8000}"
HEALTH_URL="http://127.0.0.1:${APP_PORT}/api/healthz"

echo "Waiting for web console health check at ${HEALTH_URL}..."
READY=0
for _ in $(seq 1 60); do
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
      READY=1
      break
    fi
  elif command -v python3 >/dev/null 2>&1; then
    if python3 -c "import urllib.request; urllib.request.urlopen('${HEALTH_URL}', timeout=2)" >/dev/null 2>&1; then
      READY=1
      break
    fi
  fi
  sleep 2
done

if [ "$READY" -ne 1 ]; then
  echo "Timed out waiting for ${HEALTH_URL}. Recent logs:" >&2
  docker compose "${COMPOSE_ARGS[@]}" logs --tail=40 init app >&2 || true
  exit 1
fi

echo ""
echo "SOC Triage Console is ready!"
echo "  URL: http://127.0.0.1:${APP_PORT}"
if [ "$CREATED_ENV" -eq 1 ]; then
  echo "  Admin Username: admin"
  echo "  Admin Password: ${GENERATED_ADMIN_PW}"
  echo "  (Credentials saved in .env; this is the only time the password is printed.)"
else
  echo "  Login with the ADMIN_USERNAME / ADMIN_PASSWORD configured in .env."
fi
echo ""
echo "Note: The local LLM model is downloading in the background ('model-init')."
echo "Track progress with: docker compose logs -f model-init"
