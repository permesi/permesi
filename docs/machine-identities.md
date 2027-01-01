# Machines

How a program gets access to your API without a person, with an agent that writes metrics as the example.
What a machine is and how it ends is in [applications](applications.md#machines), the request in
[client credentials](oauth-token-exchange.md#machines). It needs a version of Permesi with client credentials: its
discovery document lists `client_credentials` in `grant_types_supported`.

![A machine writes metrics through a gateway](diagrams/machine-identities.svg)

*Source: [diagrams/machine-identities.d2](diagrams/machine-identities.d2)*

1. The program sends its ID and secret to Permesi and gets a token for up to five minutes.
2. It sends the token with each request.
3. The gateway checks the signature with the published keys, then the issuer, audience, scope and kind. It asks
   Permesi for the keys now and then, never about a single request.
4. It hands on `sub` in a header. Your API looks up what this identity may see.

## Create the machine

You need an application for the API and a scope that it defines, here `metrics:write`. Open the application in
the console, then **Machines** and **Add a machine**. Give it a name, choose the permission, and copy the ID and
the secret: the secret is shown only now. **Set it up** on the page of the machine has the settings below with its
real values.

A program can do the same through the [API](applications.md#api), with the session of an operator who signed in
within the last ten minutes:

```http
POST /v1/applications/<application ID>/machines
Content-Type: application/json

{"name": "Agent of server 12", "scopes": ["metrics:write"]}
```

The answer has the ID of the machine and, only this once, its secret. Give each agent a machine of its own, so
that you can stop one alone. An agent that collects from fifty servers is one machine.

## The agent

For vmagent 1.159:

```sh
-remoteWrite.url=https://write.example.com/api/v1/write
-remoteWrite.oauth2.clientID=<machine ID>
-remoteWrite.oauth2.clientSecretFile=/etc/vmagent/permesi-secret
-remoteWrite.oauth2.tokenUrl=https://auth.example.com/token
'-remoteWrite.oauth2.scopes="metrics:write"'
```

- Several scopes are separated by `;`. Keep the double quotes: without them vmagent cuts the list at the first comma in a
  name. The single quotes are for the shell.
- vmagent has no setting for the CA of the token address. A private one must be in the trust store of the system,
  or in the file that `SSL_CERT_FILE` names.
- While Permesi is away, vmagent keeps the metrics and sends them later. It pauses up to a minute between two tries.
- **Its log can mislead.** When the first request for a token fails, for example because the scope is missing, vmagent
  tries again with the secret in the form and logs only that second answer, `invalid_client`. The log of Permesi has
  the reason of the first one with the ID of the machine.

**A new secret:** create it on the page of the machine and write it into the file. vmagent reads the file again and
needs no restart. The old secret works for another day, or for the time that you choose. End it as soon as the page
shows that the new one was used. In the API, `expected_current` names the secret that the new one replaces.

## The secret from OpenBao

This is optional. A file that you write by hand works as well, and vmagent can't tell the difference. With many servers,
OpenBao gives you one place to change a secret, and its Agent writes the file. It needs no Kubernetes.

**Applications get a mount and a policy of their own, or an OpenBao of their own. Never give them access to the mounts
with the keys of Permesi and Genesis**: `secret/permesi`, `transit/*`, `database` and `pki*`. Whoever can sign with
`transit/permesi` can make a token for anybody.

The example is vmagent on a plain server with systemd, which runs as the user and group `vmagent`.

1. Prepare OpenBao, signed in as its administrator. The policy allows one path, and the Agent to renew its own login:

   ```sh
   bao secrets enable -path=apps -version=2 kv
   bao auth enable -path=apps-approle approle

   bao policy write vmagent-server-12 - <<'POLICY'
   path "apps/data/vmagent/server-12" { capabilities = ["read"] }
   path "auth/token/renew-self"       { capabilities = ["update"] }
   POLICY

   bao write auth/apps-approle/role/vmagent-server-12 \
     token_policies=vmagent-server-12 token_no_default_policy=true \
     token_ttl=1h token_max_ttl=24h
   ```

   The first two lines are needed once, the others for each server.

2. Store the secret of the machine. The command waits until you paste it and press Enter. It shows nothing, and the
   secret gets neither into the history of the shell nor into the list of processes. Without a secret it stores nothing:

   ```sh
   bash -c 'read -rs SECRET && [[ $SECRET == pms.* ]] &&
     printf %s "$SECRET" | bao kv put -mount=apps vmagent/server-12 client_secret=- || echo "Nothing stored." >&2'
   ```

3. On the server, as root, install `bao` and make a user for the Agent. Copy the CA of OpenBao to
   `/etc/openbao-agent/ca.pem`:

   ```sh
   useradd --system --shell /usr/sbin/nologin openbao-agent
   install -d -m 0755 /etc/openbao-agent
   ```

4. Give the server its login, from where you are signed in to OpenBao:

   ```sh
   role=auth/apps-approle/role/vmagent-server-12
   bao read -field=role_id $role/role-id |
     ssh root@server-12 'umask 077; cat > /etc/openbao-agent/role-id'
   bao write -f -field=secret_id $role/secret-id |
     ssh root@server-12 'umask 077; cat > /etc/openbao-agent/secret-id'
   ssh root@server-12 'chown openbao-agent: /etc/openbao-agent/*-id && chmod 0400 /etc/openbao-agent/*-id'
   ```

5. Write `/etc/openbao-agent/agent.hcl`:

   ```hcl
   vault {
     address = "https://openbao.example.com:8200"
     ca_cert = "/etc/openbao-agent/ca.pem"
   }

   auto_auth {
     method "approle" {
       mount_path = "auth/apps-approle"
       config = {
         role_id_file_path                   = "/etc/openbao-agent/role-id"
         secret_id_file_path                 = "/etc/openbao-agent/secret-id"
         remove_secret_id_file_after_reading = false
       }
     }
   }

   template_config {
     static_secret_render_interval = "5m"
   }

   template {
     contents             = "{{ with secret \"apps/data/vmagent/server-12\" }}{{ .Data.data.client_secret | trimSpace }}{{ end }}"
     destination          = "/var/lib/permesi-machine/secret"
     create_dest_dirs     = false
     perms                = "0440"
     backup               = false
     error_on_missing_key = true
   }
   ```

   - Without `remove_secret_id_file_after_reading = false` the Agent deletes its login after the first read and can't
     sign in after a restart.
   - `trimSpace` removes a line break that came into OpenBao with the secret.

6. Write `/etc/systemd/system/openbao-agent.service`:

   ```ini
   [Unit]
   Description=OpenBao Agent for the Permesi secret of vmagent
   Wants=network-online.target
   After=network-online.target

   [Service]
   User=openbao-agent
   Group=vmagent
   StateDirectory=permesi-machine
   StateDirectoryMode=0750
   ExecStart=/usr/local/bin/bao agent -config=/etc/openbao-agent/agent.hcl
   Restart=always
   RestartSec=5
   LimitCORE=0
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes

   [Install]
   WantedBy=multi-user.target
   ```

   `Group=vmagent` lets vmagent read the file, and nobody else. The file is in `/var/lib`, so it is still there after
   the server restarts while OpenBao is away.

7. Start it, and give vmagent `-remoteWrite.oauth2.clientSecretFile=/var/lib/permesi-machine/secret`:

   ```sh
   systemctl daemon-reload
   systemctl enable --now openbao-agent
   ```

   The file is there a few seconds later, otherwise `journalctl -u openbao-agent` has the reason. The order
   doesn't matter: without the file vmagent keeps the metrics and tries again. If you wrote the file by hand before,
   delete it first. The Agent doesn't touch a file that already has the same secret, not even its permissions.

In a container, mount the directory and not the file. The Agent replaces the file, and a mounted file stays the old one.

**A new secret:** create it in Permesi, then repeat step 2. With the `5m` above, the Agent asks
OpenBao about every four and a half minutes, and vmagent uses the new secret a second later. `systemctl restart openbao-agent` does it at once. End the
old secret when the page of the machine shows that the new one was used. Keep the interval at an hour or less: then
most of the day for which the old secret works is left for an outage.

If the old secret ends too early, vmagent gets no new token. It keeps the metrics and sends them about a minute after
the file has the new secret.

**When OpenBao is away:** the file stays and vmagent goes on with it, also after a restart of the Agent or the server.
After OpenBao is back and unsealed, the Agent can need five more minutes. If it is the same OpenBao that Permesi uses,
Permesi can't sign tokens meanwhile, and vmagent keeps the metrics until it can.

**What it doesn't protect:** root on the server can read the file and the login of the Agent. To stop a server, stop its
machine in Permesi, and run `bao delete auth/apps-approle/role/vmagent-server-12`. The Agent can
then neither sign in nor renew its login, which ends within the `token_ttl`, here an hour.

In a cluster only the sign-in of the Agent changes: a `method "kubernetes"` in place of `method "approle"`, with a role
that has the same policy. Mount, policy, template and vmagent stay as they are.

## How many machines

An application can have 5,000 machines, stopped ones included. `PERMESI_MAX_MACHINES_PER_APPLICATION` changes that, up to
25,000: deleting an application ends all its machines in one transaction, which must stay fast. Give all replicas the
same number, because the one that gets the request decides.

A lower number ends nothing. The machines that exist keep working, and the application gets no new one (`409
machine_limit`) until enough are deleted.

## Many agents behind one address

Every replica gives one address 16 token requests a second for all its machines, or 32 at once after a pause, and answers at
most 128 a second for all addresses. All replicas together give one address at most 1,200 a minute. An agent asks about
every four minutes, so 3,500 behind one address fit with one replica, and 4,500 with two or more. Somebody at that address who has no secret can
use up its share, and many addresses together those of the replica: agents then wait and keep their metrics. People have shares of their own, so 1,000 agents that come
back at once hardly slow them down. Thousands of requests a second do, even when all are refused; see
[Load](load.md#with-machines). If strangers can reach `/token`, put a limit in front of Permesi.

## The gateway

For Envoy Gateway, on the route for writing:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: {name: metrics-write}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: metrics-write}
  jwt:
    providers:
    - name: permesi
      issuer: https://auth.example.com
      audiences: ["https://auth.example.com/apps/<application ID>"]
      remoteJWKS:
        uri: https://auth.example.com/.well-known/jwks.json
        cacheDuration: 60s
      extractFrom:
        headers: [{name: Authorization, valuePrefix: "Bearer "}]
      claimToHeaders: [{claim: sub, header: x-identity}]
  authorization:
    defaultAction: Deny
    rules:
    - action: Allow
      principal:
        jwt:
          provider: permesi
          scopes: ["metrics:write"]
          claims: [{name: principal_kind, values: ["machine"]}]
```

- **Never leave out `audiences`.** Envoy then checks none, and a token of any other application with a scope of the
  same name gets in.
- **`authorization` is needed too.** Without it every valid token of the application may write.
- All `scopes` of the list must be in the token. The ready text in the console asks for all permissions of that one
  machine, so it refuses others that have fewer. List only what the route needs.
- `principal_kind` keeps people out, who may have the same scope. Leave it out on a route for both.
- `extractFrom` keeps tokens out of addresses, which end up in logs.
- Remove `x-identity` from every request before anything else, with early header changes in the
  `ClientTrafficPolicy`. Otherwise a route without this policy hands on what the caller wrote:

  ```yaml
  apiVersion: gateway.envoyproxy.io/v1alpha1
  kind: ClientTrafficPolicy
  metadata: {name: remove-identity}
  spec:
    targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: <name of the gateway>}
    headers:
      earlyRequestHeaders:
        remove: ["x-identity"]
  ```

- Let only the gateway reach your API, for example with a `NetworkPolicy`. Whoever reaches it past the gateway can
  write any identity into `x-identity`.

- An external check (`extAuth`) runs before the token is checked by default, so it must not trust the header.
- Keep `cacheDuration` below the 15 minutes that a new signing key
  [waits before it signs](oauth-token-exchange.md). Envoy doesn't ask again for a key that it doesn't know.
- Answer a refused token with 401 or 403, as Envoy does. vmagent keeps the metrics then, and throws them away after
  400, 409 or 415.

With Envoy alone, without Envoy Gateway, allow TLS 1.3 for the address of the keys
(`tls_maximum_protocol_version: TLSv1_3`), as Envoy Gateway does. Otherwise Envoy can't read them from a server with an
ECDSA certificate and refuses every token with "Jwks remote fetch is failed".

Your API gets the token as well. Don't log it. Leave the debug log of Envoy off in production, because its JWT filter
(`jwt_authn`) writes the whole token there.

## Whose data is it?

Use `sub`, here `x-identity`, to look up the tenant in your own data. It is `machine_` and an ID for a machine, and the
account ID for a person, so the two never mix. Never use `client_id`: for a person that is the program they use, the
same for everybody. Permesi puts no tenant into the token, because it doesn't know your tenants.

## When access must end

After you stop a machine or end its secret, Permesi gives out no more tokens. The gateway accepts the last one until it
ends, and Envoy for another 60 seconds: **count on six minutes** with the defaults. When that is too long:

- block the `sub` at the gateway with a `Deny` rule before the others, or
- let the API ask [`/introspect`](ending-access.md), which knows at once.

`PERMESI_OAUTH_MACHINE_TOKEN_TTL_SECONDS` shortens the life to one minute at least. The agents then ask more often.

## Tested

`just oauth-scenario-machines` runs this with Envoy 1.39.6, vmagent 1.159, VictoriaMetrics and the Agent of OpenBao
2.7.4 on one computer. See [scenario coverage](oauth-scenarios.md). The steps for a plain server were tried by hand on
Debian 13 with systemd in a container, without `ssh`, and with OpenBao over HTTPS. The sign-in with Kubernetes was not. Envoy has the filters that Envoy Gateway makes of the policy above, written by
hand. The policies themselves were not run on Kubernetes.
