# A second instance on the same servers

One PostgreSQL cluster and one OpenBao can serve more than one pair of Permesi and Genesis, for
example a production and a staging pair of the same operator. Each further pair gets a short name.
Without a name everything works as before, and an existing installation needs no change.

The name has 1 to 16 lowercase letters and digits and starts with a letter. `pg`, `default`,
`permesi`, `genesis`, `openbao` and the names of OpenBao paths such as `secret` are refused. An instance cannot be renamed later.
This guide uses `shop`.

| Object | First pair | Pair `shop` |
| --- | --- | --- |
| Databases | `permesi`, `genesis` | `shop_permesi`, `shop_genesis` |
| Owner roles | `openbao_permesi`, `openbao_genesis` | `openbao_shop_permesi`, `openbao_shop_genesis` |
| Runtime roles | `permesi_runtime`, `genesis_runtime` | `shop_permesi_runtime`, `shop_genesis_runtime` |
| Scheduled jobs | `genesis_tokens_rollover`, … | `shop_genesis_tokens_rollover`, … |
| OpenBao | root namespace | namespace `shop` |

## What the two pairs share

Neither pair's services can read the other's databases, credentials, keys or secrets. The pairs are
not independent of each other, though, and they belong to **one operator**:

- CPU, memory, disk and `max_connections` of PostgreSQL. Each database has a connection limit, 48 for
  Permesi and 32 for Genesis unless `permesi_connection_limit` or `genesis_connection_limit` says
  otherwise. One pair cannot take all connections, but the limits of all pairs together must fit into
  `max_connections`.
- Backups, upgrades and outages of PostgreSQL and OpenBao.
- An OpenBao operator with a token of the root namespace manages both.

Use separate servers when the pairs belong to different parties.

## Set it up

1. **PostgreSQL.** Check first that `shop/` is neither a mount nor a namespace in OpenBao. Generate two new owner passwords. Run the bootstrap of
   [SETUP.md](../SETUP.md#3-database-configuration-postgres-19) with these three lines changed:

   ```bash
   entry "$PGHOST" "$PGPORT" shop_permesi openbao_shop_permesi "$PERMESI_DB_OWNER_PASSWORD"
   entry "$PGHOST" "$PGPORT" shop_genesis openbao_shop_genesis "$GENESIS_DB_OWNER_PASSWORD"
   psql -X --no-password -U "$DB_ADMIN" -d postgres -v instance=shop -f db/sql/00_init.sql
   ```

   It stops before it creates anything if the name is not allowed, or if a database or role with one
   of its names belongs to something else. Like every bootstrap it revokes the right to
   connect to `postgres` and `template1` from `PUBLIC`. Register the web client with Genesis as for the first pair,
   as `openbao_shop_genesis` in `shop_genesis`.

2. **Scheduled jobs.** Add the new owners and databases to `pg_ident.conf` and `pg_hba.conf` if you
   use the `peer` login described in `cron_jobs.sql`. Then, in the `postgres` database:

   ```sh
   psql … -v ON_ERROR_STOP=1 -v instance=shop -f db/sql/cron_jobs.sql
   psql … -v ON_ERROR_STOP=1 -v instance=shop -f db/sql/check.sql
   ```

3. **OpenBao namespace and state key.** With a token of the root namespace:

   ```bash
   bao namespace create shop
   bao secrets enable -namespace=shop -path=transit/opentofu transit
   bao write -namespace=shop -f transit/opentofu/keys/permesi-state type=aes256-gcm96
   ```

4. **OpenTofu.** The second pair needs its own state, encrypted with the key in its namespace. Prepare
   the shell as in [SETUP.md](../SETUP.md#running-opentofu), without `VAULT_NAMESPACE`, then:

   ```bash
   tofu workspace new shop
   export BAO_NAMESPACE=shop TF_VAR_instance=shop
   tofu init -lockfile=readonly
   ```

   Keep this order. `tofu init` reads the state of the selected workspace, and the key of the new namespace
   cannot decrypt the state of the first pair.

   Run the apply snippet of SETUP.md with the new owner passwords and the DNS names of the new pair.
   The token stays one of the root namespace, because OpenBao accepts rate limits only there. The plan
   stops if the workspace and the name do not match. It cannot recognize a first pair whose state you
   keep in a workspace called `shop`, so choose a name that `tofu workspace list` does not show.
   Do not use `-target` here: a targeted plan can skip these checks. For later work on the first pair,
   unset both variables and select its workspace again, normally `tofu workspace select default`.

5. **Secrets.** Create the remaining records as for the first pair, with `-namespace=shop`:
   `admission-authority`, `email-outbox` and, if you use them, `avatar-s3` and `turnstile`. Never copy
   the values of the first pair. Afterwards rotate the owner passwords with
   `bao write -namespace=shop -f database/rotate-root/permesi` and `…/genesis`.

6. **OpenBao Agent.** The services of a further pair reach OpenBao through an Agent. Tell its login
   which namespace to use:

   ```hcl
   auto_auth {
     method "approle" {
       namespace = "shop"
       # config as for the first pair
     }
   }
   ```

   With the Helm charts, `openbao.namespace: shop` does this and step 7's namespace settings. With [single-use SecretIDs](../openbao/README.md#agent-approle-with-single-use-secretids)
   the Agent of the issuer needs the same line, and the issuer helper `--namespace shop`. For [Kubernetes auth](../openbao/README.md#agent-with-kubernetes-auth) create the auth mount inside
   the namespace.

7. **Services.** Give each service its database and its namespace. The Agent does not add the
   namespace to the requests it forwards, so both are needed:

   ```bash
   PERMESI_DSN='postgres://db.internal:5432/shop_permesi?sslmode=verify-full&…'
   PERMESI_OPENBAO_URL=/run/openbao/shop-permesi.sock
   PERMESI_OPENBAO_NAMESPACE=shop

   GENESIS_DSN='postgres://db.internal:5432/shop_genesis?sslmode=verify-full&…'
   GENESIS_OPENBAO_URL=/run/openbao/shop-genesis.sock
   GENESIS_OPENBAO_NAMESPACE=shop
   ```

   Forgetting the namespace is safe: the Agent's token has no rights outside it, and the service does
   not start. Direct logins over TCP have no namespace support, and the setting is refused there.

   Give the pair its own host names and mail sender. These settings name the instance and have no default:

   ```bash
   GENESIS_ADMISSION_ISS=https://genesis.shop.example
   PERMESI_ADMISSION_ISS=https://genesis.shop.example
   PERMESI_OIDC_ISSUER=https://auth.shop.example
   PERMESI_OPAQUE_SERVER_ID=auth.shop.example
   PERMESI_FRONTEND_BASE_URL=https://shop.example
   ```

   The images are the same for every pair, also the web image: only its
   [`config.js`](../apps/web/README.md#settings-of-an-instance) differs.

## Later

- **Upgrade** each pair on its own, with [`upgrade_permesi.sql`](../SETUP.md#upgrading-the-database)
  against `shop_permesi` as `openbao_shop_permesi`, and `upgrade_genesis.sql` against `shop_genesis` as
  `openbao_shop_genesis`. Each script takes the pair from the database it is
  connected to. It refuses when the database and the owner belong to different pairs, for example
  after a backup was restored under another name. Any other database name counts as the first pair
  when `openbao_permesi` or `openbao_genesis` owns it.
- **Reset.** `reset_all.sql` removes only the first pair. There is no script that removes one named
  pair.
