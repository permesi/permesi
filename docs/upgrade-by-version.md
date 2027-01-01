# What an upgrade needs from your version

The steps of every upgrade are in [Upgrading the database](../SETUP.md#upgrading-the-database). Some versions need
more than that. Find the version you come from and do what every matching line says. "Step" means a step there.

| You come from | When | Also do this |
| --- | --- | --- |
| 0.7.0 to 0.7.5 | step 5 | If somebody wrote a sign-in provider with an ID like `oidc_corp` into the database: [rename it](#a-sign-in-provider-written-by-hand). |
| 0.7.0 | step 6 | Name your proxies in `PERMESI_AUTH_TRUSTED_PROXIES`; a range of every address is refused. The TLS certificate has to belong to its key. Each replica uses up to three connections to the mail relay. |
| 0.7.0 | step 6 | The Debian packages of 0.7.0 turn both services off when they are replaced. Start them with `systemctl enable --now genesis.service permesi.service`, and not before step 6. |
| 0.7.0 to 0.7.2 | before step 6 | Rename `PERMESI_EMAIL_METRICS_ADDR` to `PERMESI_METRICS_ADDR`. Permesi does not start with the old name. |
| 0.7.0 to 0.7.2 | before step 6 | Apply the [OpenTofu module](../openbao/contrib/opentofu/README.md) of the new version. With an OpenBao Agent, set the `token_ttl` of its login to at least one hour. Allow one more database connection per replica. |
| 0.7.0 to 0.7.3 | step 6 | Every [admission token has to name its purpose](registration-security.md#admission-tokens). Replace Genesis, Permesi and the web application together, and ask people to reload open pages. A program of your own that calls `/token` of Genesis has to send `purpose`. |
| 0.7.3 to 0.7.5 | after step 5 | If you ever ran `separate_owner.sql`, run the new one once more. |
| 0.7.0 to 0.7.5 | step 7 | Use the new `check.sql`. If the jobs of `pg_cron` end with `connection failed`, set `cron.host` and create the jobs again, as in [pg_cron setup](../SETUP.md#pg_cron-setup-one-time). |
| 0.7.0 to 0.7.7 | before step 6 | If you run `openbao/prune_transit_versions.sh`, replace every copy, see [below](#the-script-that-removes-old-key-versions). |
| 0.7.0 to 0.7.7 | before step 6 | If you copied `contrib/openbao-agent/*.hcl`: write `reload = true` without quotes and remove `cache {}`. The corrected examples start with OpenBao 2.7.4. The Helm charts are not affected. |
| 0.7.0 to 0.7.7 | step 6 | A client may prove itself in one way only: its secret with Basic, or none for a public client. A secret in the form is refused with `invalid_client`. |
| 0.7.0 to 0.7.7 | step 6 | A script that changes the permissions of a client has to say [which ones it read](#a-script-that-changes-permissions). |
| 0.7.0 to 0.7.8 | step 6 | An application may [ask for a new sign-in](step-up.md) only once every replica is new. Sessions from before the upgrade have no known time, so it asks each person once more. |
| 0.7.0 to 0.7.8 | step 6 | The packages bring stricter units for both services. They see neither `/home` nor `/root` and write only below `/run/<service>`. If you have a drop-in or pass paths as arguments, read [the units for systemd](../SETUP.md#the-units-for-systemd) first. |
| 0.7.0 to 0.7.8 | after step 7 | Agents from `contrib/openbao-agent` keep running as they are. When it suits you, [give each a user of its own](../openbao/contrib/opentofu/README.md#move-an-agent-to-a-user-of-its-own), then let its certificate [renew itself](../openbao/contrib/opentofu/README.md#renew-the-bootstrap-certificate). |

## A sign-in provider written by hand

From 0.7.6 on, an ID that starts with `oidc_` means a server that an operator added in the console. Permesi never used
a row that somebody wrote into `identity_providers` with such an ID before, and the upgrade stops when it finds one.
It names the rows and changes nothing. To keep a row and the accounts connected with it, give it another ID. Run this
as `openbao_permesi` in the database of Permesi, here for `oidc_corp`, and repeat the upgrade:

```sql
DO $$ BEGIN
    INSERT INTO identity_providers (provider, client_id, client_secret, enabled, address)
        SELECT 'old_corp', client_id, client_secret, enabled, address
        FROM identity_providers WHERE provider = 'oidc_corp';
    UPDATE user_identities SET provider = 'old_corp' WHERE provider = 'oidc_corp';
    -- Since 0.7.2 more rows name the provider. Deleting it would delete its entry rules too.
    IF to_regclass('public.entry_rules') IS NOT NULL THEN
        UPDATE identity_providers AS new SET new_people = old.new_people, company_hours = old.company_hours
            FROM identity_providers AS old WHERE new.provider = 'old_corp' AND old.provider = 'oidc_corp';
        UPDATE user_origins SET provider = 'old_corp' WHERE provider = 'oidc_corp';
        UPDATE entry_rules SET provider = 'old_corp' WHERE provider = 'oidc_corp';
    END IF;
    DELETE FROM identity_providers WHERE provider = 'oidc_corp';
END $$;
```

It either does all of it or nothing. Sign-ins with this provider that are in progress end. The row gets a new
revision and time stamp, and the audit log keeps the old ID.

Nobody can sign in with the renamed row. Add the server [in the console](sign-in-providers.md#add-a-server-of-your-own) for
that. It doesn't know the old connections, and an operator can't make them: each person signs in with a password or a
passkey and connects it under **Security**. Somebody who has neither sets a password with **Forgot password** first, if
password reset is on. [Company accounts](sign-in-providers.md#personal-and-company-accounts) can't connect a provider, so
they can't sign in any more.

## The script that removes old key versions

An old `openbao/prune_transit_versions.sh` can delete the version that still signs, because a new one now signs only
after 15 minutes. Stop it before step 6 and start the new one afterwards. It needs:

- `OPENBAO_TRANSIT_SIGNING_ONLY=true` for the key `oidc-signing`.
- `OPENBAO_TRANSIT_VERSION_IN_USE` for the key of Genesis, with the value of `GENESIS_ADMISSION_SIGNING_VERSION`.
- `OPENBAO_TRANSIT_SIGNING_DELAY_SECONDS` if you change `PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS`, at least as long.
- A whole number from 1 on in `OPENBAO_TRANSIT_KEEP_VERSIONS`. The script refuses anything else.

The one of 0.7.6 and older could also make withdrawn versions valid again. If you ever withdrew some, check
`min_decryption_version`. If it is too low, follow [the steps after a leak](ending-access.md#if-the-signing-key-leaks).

## A script that changes permissions

`GET /v1/applications/{app_id}/clients/{client_id}/scopes` answers with the list the client has now. Send that list
back as `expected_scopes`, together with the new one:

```json
{"expected_scopes": ["orders:read"], "scopes": ["orders:read", "orders:write"]}
```

If somebody else changed the list in between, the answer is 409 `scopes_changed` and nothing changes. Read it again
and decide again. Leave out `expected_scopes` only when the list is empty.
