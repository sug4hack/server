from authlib.integrations.starlette_client import OAuth
from authlib.integrations.starlette_client.apps import StarletteOAuth2App

from app.config import settings

KEYCLOAK_INTERNAL = "http://keycloak:8080/realms/perisai"


class InternalKeycloakOAuth2App(StarletteOAuth2App):
    async def load_server_metadata(self):
        metadata = await super().load_server_metadata()

        # Pastikan identitas issuer tetap sesuai konfigurasi OIDC.
        if metadata.get("issuer") != settings.oidc_issuer:
            raise RuntimeError("Keycloak issuer mismatch")

        # Gunakan jaringan internal Docker untuk komunikasi server-to-server.
        metadata.update(
            {
                "token_endpoint": (
                    f"{KEYCLOAK_INTERNAL}/protocol/openid-connect/token"
                ),
                "jwks_uri": (f"{KEYCLOAK_INTERNAL}/protocol/openid-connect/certs"),
                "userinfo_endpoint": (
                    f"{KEYCLOAK_INTERNAL}/protocol/openid-connect/userinfo"
                ),
            }
        )

        return metadata


oauth = OAuth()

oauth.register(
    name="keycloak",
    client_cls=InternalKeycloakOAuth2App,
    server_metadata_url=(f"{KEYCLOAK_INTERNAL}/.well-known/openid-configuration"),
    client_id=settings.oidc_client_id,
    client_secret=settings.oidc_client_secret,
    client_kwargs={
        "scope": "openid profile email",
        # Aktifkan Proof Key for Code Exchange (PKCE).
        # Gunakan metode SHA-256 sesuai rekomendasi keamanan.
        "code_challenge_method": "S256",
    },
)
