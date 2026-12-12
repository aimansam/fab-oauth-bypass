#!/bin/bash
set -e

RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
BOLD='\033[1m'
RESET='\033[0m'

echo -e "${BOLD}============================================${RESET}"
echo -e "${BOLD} FAB OAuth Whitelist Bypass — Setup${RESET}"
echo -e "${BOLD}============================================${RESET}"
echo

cd "$(dirname "$0")"

# Host-reachable address for Keycloak's browser-facing URLs (issuer,
# authorization endpoint). Override by editing .env before running setup.sh.
if [ ! -f .env ]; then
    HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ -z "$HOST_IP" ] && HOST_IP=127.0.0.1
    echo "HOST_IP=${HOST_IP}" > .env
    echo -e "${YELLOW}[*] Wrote .env (HOST_IP=${HOST_IP})${RESET}"
fi

echo -e "${YELLOW}[*] Pulling images...${RESET}"
docker compose pull 2>&1 | grep -E "Pull|Pulled|pull" || true

# Containers from older revisions (e.g. the Airflow 2 "airflow-webserver"
# service) are orphans after a service rename and can keep ports busy.
echo -e "${YELLOW}[*] Removing stale containers from previous setups...${RESET}"
docker compose down --remove-orphans 2>/dev/null || true

echo -e "${YELLOW}[*] Starting services...${RESET}"
docker compose up -d 2>&1

echo -e "${YELLOW}[*] Waiting for Keycloak...${RESET}"
until curl -sf http://localhost:28080/realms/airflow >/dev/null 2>&1; do
    sleep 3
    printf "."
done
echo -e " ${GREEN}ready${RESET}"

echo -e "${YELLOW}[*] Waiting for Airflow API server...${RESET}"
attempt=0
until curl -sf http://localhost:18080/auth/login/ >/dev/null 2>&1; do
    sleep 5
    printf "."
    attempt=$((attempt + 1))
    if [ $attempt -gt 60 ]; then
        echo -e "\n${RED}[!] Airflow did not start in 5 minutes${RESET}"
        echo -e "${YELLOW}    Check logs: docker compose logs airflow-api-server${RESET}"
        exit 1
    fi
done
echo -e " ${GREEN}ready${RESET}"

FAB_VERSION=$(docker compose exec -T airflow-api-server python -c \
    'import flask_appbuilder; print(flask_appbuilder.__version__)' 2>/dev/null | tr -d '\r' || true)

echo
echo -e "${GREEN}${BOLD}[+] Setup complete!${RESET}"
echo
echo -e "  Airflow:  ${BOLD}http://localhost:18080${RESET}  (3.4.1 / FAB ${FAB_VERSION:-5.2.2})"
echo -e "  Keycloak: ${BOLD}http://localhost:28080${RESET}  (admin/admin)"
echo
echo -e "  ${YELLOW}Run ./poc.sh to demonstrate the bypass${RESET}"
echo -e "  ${YELLOW}Or login with Keycloak manually at http://localhost:18080/auth/login/${RESET}"
echo
echo -e "    Legit user:    legit    / password  (legit@company.com)"
echo -e "    Attacker:      attacker / password  (attacker@evilcompany.com)"
echo -e "    Attacker 2:    hacker   / password  (hacker@notcompany.com)"
