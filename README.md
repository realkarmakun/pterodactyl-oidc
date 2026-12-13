# OpenID Connect for Pterodactyl

Let users sign in to **Pterodactyl Panel 2.0.0** with an OIDC provider. Map provider groups to server permissions or full Panel administrator access.

## Set up

1. Download the `.pteroext` installer from GitHub Releases. Upload and enable it under **Admin → Extensions**. Keep a working local administrator account for recovery.
2. Register a confidential client in your provider. Copy the exact callback URL from **Admin → OIDC groups**. Enable authorization code and refresh grants, PKCE S256, `client_secret_basic`, and RS256 signing with a key ID.
3. In **Admin → Extensions → OpenID Connect**, enter the exact issuer URL, client ID, and secret. The default scopes are `openid profile email offline_access`. Configure UserInfo to return a stable `sub`, an email with `email_verified: true` for new accounts, and current groups as an array.
4. Sign in again as an administrator and select **Admin → OIDC groups → Test connection**. Once it passes, turn on **Enable sign-in and group mappings** in the extension settings.
5. Under **OIDC groups**, enter an exact group name and select its server and permissions. Granting full Panel administrator access requires separate confirmation.

Use HTTPS for the Panel and keep provider endpoints on the issuer’s HTTPS origin. If the issuer resolves to a private IPv4 address, add its exact hostname to `OIDC_PRIVATE_ISSUER_HOSTS`. Run the Panel scheduler every minute and keep queue workers running.

## Accounts and permissions

- On **first login**, the Panel creates an ordinary account for a user with a verified email. If the email already belongs to a Panel user, they sign in locally, complete any required MFA, and confirm the link in **Account → OpenID Connect**.
- The Panel checks **group membership** every five minutes. Losing a group removes its permissions from browser and API access while the user stays signed in. If checks stop, mapped permissions expire 15 minutes after the last successful check. SFTP uses native Panel permissions.
- For **recovery**, a local administrator can disable the extension with `php artisan p:extension:disable oidc`. This clears stored provider tokens and withdraws mapped access. Manual permissions, identity links, and mappings are preserved.

## Build and release

Use Node 24 and Podman (or set `CONTAINER_ENGINE=docker`). Run these commands from the repository root.

```sh
git clone --branch v2.0.0 --depth 1 https://github.com/pterodactyl/panel.git .build/panel
sh oidc/scripts/package.sh
```

The script tests the extension and writes the installer and checksum to `release/`. A Git tag matching the version in `oidc/extension.json`, such as `v1.0.0`, publishes both files to GitHub Releases.

Licensed under [LGPL-3.0-only](LICENSE). The installer includes the license texts and [third-party notices](oidc/resources/licenses/NOTICE.txt).
