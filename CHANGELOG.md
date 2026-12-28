# Changelog

Releases before 0.7.0 are described on the [releases page](https://github.com/permesi/permesi/releases).

## Unreleased

No SQL changes since 0.7.0.

- The Debian and RPM packages create the system user of their service, and the service can read its
  configuration directory. Before, `useradd` was needed by hand.
- They run on older systems too, such as Debian 12 and Red Hat Enterprise Linux 9. The RPM of 0.7.0 refused the
  latter.
- Updating the Debian package no longer stops and disables the service. The package of 0.7.0 still does it once,
  when you update from it: run `systemctl enable --now permesi.service genesis.service` afterwards.
- Both packages have a short description with a contact address, and contain examples for the OpenBao Agent that the services need.
- A release checks its libraries and images for known vulnerabilities before it signs them.

## [0.7.0] - 2026-12-28

0.7.0 is a new starting point. One instance is one space with applications; organizations, projects and
environments are gone.

### Before you install

There is **no upgrade from 0.6**. Accounts, organizations and OAuth clients are not taken over: everybody signs
up again, and every application gets a new client ID.

1. Stop Permesi and Genesis and take a backup. It is the only way back to 0.6. Then end the old database logins
   with `bao lease revoke -prefix database/creds/permesi` and the same for `database/creds/genesis`.
2. As the database administrator run `REVOKE pg_signal_backend FROM openbao_permesi, openbao_genesis;`. Version 0.6
   gave them this right, and the SQL of 0.7.0 stops while they have it. Then replace the `permesi` database by an
   empty one that belongs to `openbao_permesi`. Apply the SQL to it **before the new version starts**, as in
   [Database configuration](https://github.com/permesi/permesi/blob/0.7.0/SETUP.md#3-database-configuration-postgres-19).
   Genesis keeps its database, so the client ID of the web app stays valid.
3. Apply the OpenTofu module of this release. It adds the key that protects the secrets of sign-in providers.
4. Set the names of the instance, which no longer have defaults: `PERMESI_ADMISSION_ISS` and
   `GENESIS_ADMISSION_ISS` (the same value), `PERMESI_OIDC_ISSUER`, `PERMESI_OPAQUE_SERVER_ID` and
   `PERMESI_FRONTEND_BASE_URL`. The web app reads its four settings only from `config.js`.
5. Remove `PERMESI_OAUTH_AUDIENCE`: the server refuses to start with it. Every application has its own audience,
   `<issuer>/apps/<id>`. Remove the `PERMESI_TENANT_*` settings too.
6. Start the new Permesi, Genesis and web app together, sign up and name the first operator.

### New

- **Applications:** platform operators create them and choose for each whether everybody or only assigned people
  can sign in. See [applications](https://github.com/permesi/permesi/blob/0.7.0/docs/applications.md) and
  [connect your first app](https://github.com/permesi/permesi/blob/0.7.0/docs/connect-your-first-app.md).
- **Sign-in providers:** Google, Microsoft, GitHub, GitLab, Discord or another Permesi. People connect one to
  the account they already have; a provider never creates an account. Off until an operator sets it up. See
  [sign-in providers](https://github.com/permesi/permesi/blob/0.7.0/docs/sign-in-providers.md).
- **First operator by link:** `permesi operator-link` prints a one-time link. The person opens it with their
  account and a passkey and needs no OpenBao token. See
  [operators](https://github.com/permesi/permesi/blob/0.7.0/docs/operator-designation.md).
- **Ending access:** token introspection, back-channel logout, signing out everywhere, and signing everybody out
  in an emergency. See [ending access](https://github.com/permesi/permesi/blob/0.7.0/docs/ending-access.md).
- **Accounts:** a new start page, a simpler public profile, and everybody can delete their own account.

### Changed

- Every image, archive, package and the web app carry the licenses of third-party code in
  `THIRD_PARTY_LICENSES.txt`.
- The web image installs the current Alpine fixes when it is built, and finished images are scanned for known
  vulnerabilities.
