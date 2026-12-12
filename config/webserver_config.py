"""
Airflow webserver config — OAuth via Keycloak with email whitelist.
Demonstrates CWE-285: FAB OAuth email whitelist bypass.
"""
import os
from flask_appbuilder.const import AUTH_OAUTH

AUTH_TYPE = AUTH_OAUTH
AUTH_USER_REGISTRATION = True
AUTH_USER_REGISTRATION_ROLE = "Admin"

OAUTH_PROVIDERS = [
    {
        "name": "keycloak",
        "icon": "fa-key",
        "token_key": "access_token",
        "remote_app": {
            "client_id": "airflow",
            "client_secret": "airflow-client-secret",
            "api_base_url": "http://192.168.0.102:28080/realms/airflow/protocol/openid-connect",
            "access_token_url": "http://192.168.0.102:28080/realms/airflow/protocol/openid-connect/token",
            "authorize_url": "http://192.168.0.102:28080/realms/airflow/protocol/openid-connect/auth",
            "server_metadata_url": "http://192.168.0.102:28080/realms/airflow/.well-known/openid-configuration",
            "client_kwargs": {
                "scope": "openid email profile",
            },
        },
    },
]

# ------------------------------------------------------------------
#  VULNERABLE WHITELIST
#  Intent: restrict to @company.com employees
#  Bug: re.search("company.com$", "attacker@evilcompany.com") matches
# ------------------------------------------------------------------
try:
    from airflow.providers.fab.auth_manager.security_manager.override import (
        FabAirflowSecurityManagerOverride,
    )
    BASE_SM = FabAirflowSecurityManagerOverride
except ImportError:
    try:
        from airflow.www.security import AirflowSecurityManager
        BASE_SM = AirflowSecurityManager
    except ImportError:
        from flask_appbuilder.security.sqla.manager import SecurityManager
        BASE_SM = SecurityManager


class VulnerableSecurityManager(BASE_SM):
    oauth_whitelists = {
        "keycloak": ["company.com"]
    }

    def oauth_user_info(self, provider, response=None):
        if provider == "keycloak":
            me = self.oauth_remotes[provider].get(
                "http://192.168.0.102:28080/realms/airflow/protocol/openid-connect/userinfo",
            )
            data = me.json()
            return {
                "username": data.get("preferred_username", ""),
                "email": data.get("email", ""),
                "first_name": data.get("given_name", ""),
                "last_name": data.get("family_name", ""),
                "role_keys": [],
            }
        return super().oauth_user_info(provider, response)


SECURITY_MANAGER_CLASS = VulnerableSecurityManager
