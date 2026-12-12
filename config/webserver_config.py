"""
Airflow 3 FabAuthManager config — OAuth via Keycloak with an email whitelist.

Demonstrates CWE-285: FAB turns each whitelist entry into a regex suffix check,
so a whitelist of ["company.com"] also admits attacker@evilcompany.com.

Loaded through [fab] config_file (AIRFLOW__FAB__CONFIG_FILE). Airflow 3's FAB
provider already knows how to read Keycloak userinfo and how to apply the
provider's "whitelist" list, so no custom security manager is required.
"""
import os

from flask_appbuilder.const import AUTH_OAUTH

AUTH_TYPE = AUTH_OAUTH
AUTH_USER_REGISTRATION = True
AUTH_USER_REGISTRATION_ROLE = "Admin"

# Browser-facing Keycloak address. Keycloak advertises this as its issuer
# (KC_HOSTNAME in compose.yml); the Airflow container reaches Keycloak over the
# compose network through the internal "keycloak" hostname instead.
HOST_IP = os.getenv("HOST_IP", "127.0.0.1")
KEYCLOAK_REALM = "airflow"
KEYCLOAK_INTERNAL = "http://keycloak:28080"
KEYCLOAK_PUBLIC = f"http://{HOST_IP}:28080"

OAUTH_PROVIDERS = [
    {
        "name": "keycloak",
        "icon": "fa-key",
        "token_key": "access_token",
        # ------------------------------------------------------------------
        #  VULNERABLE WHITELIST
        #  Intent: restrict access to @company.com employees.
        #  Bug: FAB 5.2.2 runs re.search(entry + "$", email). The "$" anchors
        #  only the end of the string, so "company.com" still matches longer
        #  sibling domains such as "attacker@evilcompany.com".
        # ------------------------------------------------------------------
        "whitelist": ["company.com"],
        "remote_app": {
            "client_id": "airflow",
            "client_secret": "airflow-client-secret",
            # Server-side calls (token exchange, userinfo) stay inside the
            # compose network.
            "api_base_url": f"{KEYCLOAK_INTERNAL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect",
            "access_token_url": f"{KEYCLOAK_INTERNAL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/token",
            "server_metadata_url": f"{KEYCLOAK_INTERNAL}/realms/{KEYCLOAK_REALM}/.well-known/openid-configuration",
            # Redirects go through the browser, so this must be host-reachable.
            "authorize_url": f"{KEYCLOAK_PUBLIC}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/auth",
            "client_kwargs": {
                "scope": "openid email profile",
            },
        },
    },
]
