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

echo -e "${YELLOW}[*] Pulling images...${RESET}"
docker compose pull 2>&1 | grep -E "Pull|Pulled|pull" || true

echo -e "${YELLOW}[*] Starting services...${RESET}"
docker compose up -d 2>&1

echo -e "${YELLOW}[*] Waiting for Keycloak...${RESET}"
until curl -sf http://localhost:28080/realms/airflow >/dev/null 2>&1; do
    sleep 3
    printf "."
done
echo -e " ${GREEN}ready${RESET}"

echo -e "${YELLOW}[*] Waiting for Airflow webserver...${RESET}"
attempt=0
until curl -sf http://localhost:18080/login/ >/dev/null 2>&1; do
    sleep 5
    printf "."
    attempt=$((attempt + 1))
    if [ $attempt -gt 60 ]; then
        echo -e "\n${RED}[!] Airflow did not start in 5 minutes${RESET}"
        echo -e "${YELLOW}    Check logs: docker compose logs airflow-webserver${RESET}"
        exit 1
    fi
done
echo -e " ${GREEN}ready${RESET}"

echo
echo -e "${GREEN}${BOLD}[+] Setup complete!${RESET}"
echo
echo -e "  Airflow:  ${BOLD}http://localhost:18080${RESET}"
echo -e "  Keycloak: ${BOLD}http://localhost:28080${RESET}  (admin/admin)"
echo
echo -e "  ${YELLOW}Run ./poc.sh to demonstrate the bypass${RESET}"
echo -e "  ${YELLOW}Or open Airflow and login with Keycloak manually:${RESET}"
echo
echo -e "    Legit user:    legit    / password  (legit@company.com)"
echo -e "    Attacker:      attacker / password  (attacker@evilcompany.com)"
echo -e "    Attacker 2:    hacker   / password  (hacker@notcompany.com)"
