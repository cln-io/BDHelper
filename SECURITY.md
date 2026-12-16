# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **private vulnerability reporting**: on this repository, open the *Security* tab and choose *Report a vulnerability*. Do not open a public issue, pull request or discussion for a security problem.

Include what you found, the affected version (the `bdhelper <version>` startup line, `GET /health` or the navbar badge), how to reproduce it and the impact you expect. Leave out real credentials, console hosts, endpoint names and other data from your own environment; example values are enough. You will get an answer as soon as the maintainer can look at it. This is a spare-time project without a bug bounty.

Only the latest image (`clnio/bdhelper:latest`, built from `main`) is maintained; fixes are not backported.

## Scope

In scope: the code in this repository and the `clnio/bdhelper` image built from it, for example:

- the OAuth-protected MCP route (`/mcp` and its metadata): token validation, group checks, the approval flow of the write-back and response-action proposals;
- the diagnose API (`/api/diagnose`, gated by `ALLOW_DIAGNOSE` and `DIAGNOSE_TOKEN`);
- leaks of secrets (console credentials, the TOTP seed, the session, API keys) to logs, API answers, the dashboard, exports or mails;
- injection, path traversal or unsafe handling of files retrieved from endpoints and of quarantine archives;
- ways for a dashboard user to act beyond their group (`DASHBOARD_USER_GROUP`, `DASHBOARD_ADMIN_GROUP`).

Out of scope:

- **Missing authentication on the dashboard and REST API.** The service is designed to run behind an authenticating reverse proxy (for example Traefik with an Authentik forward-auth middleware) that signs users in and supplies the identity and group headers. It has no application-level login of its own, except the OAuth MCP route and the diagnose token. Exposing it without such a proxy is a deployment error, not a vulnerability; forged identity headers that reach the app because the proxy does not strip or set them are likewise a proxy configuration issue.
- Vulnerabilities in Bitdefender GravityZone itself: report those to Bitdefender.
- Changes in the console's internal interfaces that break this project (see the README's disclaimer).
- Findings that need an already compromised host, container or administrator account.
