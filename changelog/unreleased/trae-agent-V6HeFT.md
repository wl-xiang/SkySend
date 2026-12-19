### ✨ Features

- **docker**: The compose file now starts a Caddy container next to SkySend that issues its own certificates, so an instance is served over HTTPS with no domain and no internet access.
- **docker**: The Caddy container can put the app pages behind Basic Auth with `BASIC_AUTH_USER` and `BASIC_AUTH_PASSWORD`, and share links stay reachable without them.
