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

Your API gets the token as well. Don't log it.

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

`just oauth-scenario-machines` runs this with Envoy 1.39.6, vmagent 1.159 and VictoriaMetrics on one computer. See
[scenario coverage](oauth-scenarios.md). Envoy has the filters that Envoy Gateway makes of the policy above, written by
hand. The policies themselves were not run on Kubernetes.
