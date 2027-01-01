# Applications

An application is something people sign in to with their Permesi account. It belongs to the whole
instance, has a name, an access rule and an audience for its access tokens, and owns one or more OAuth
clients and its own delegated scopes. There is no level above it: one instance is one space, with one
user ID per account in every application. A separate space is a
[second instance](second-instance.md).

![Applications and who decides what](diagrams/application-authorization-model.svg)

*Source: [diagrams/application-authorization-model.d2](diagrams/application-authorization-model.d2)*

## Who manages them

Every enabled [platform operator](operator-designation.md) manages every application. Global user roles
(`owner`, `admin`, `editor`, `member`) and delegated OAuth scopes do not. Everybody else gets the same
`403` for each address below `/v1/applications`, whether or not the application exists, and the console
answers with its 404 page. Ordinary accounts see an application only when they sign in to it and later
under [Connected apps](oauth-foundation.md#authorization-code--pkce).

Managing an application does not include signing in to it. An operator who wants to use an `assigned`
application has to be allowed like anyone else.

## Who can sign in

The access rule has no default, because either answer can be a mistake. Whoever creates an application
chooses one:

- `everyone`: every active account of the instance, also those created later.
- `assigned`: only people an operator allowed.

One entry per person is the exception to the rule. `blocked` keeps a person out whatever the rule says;
`allowed` lets them in and also stays when the rule changes to `assigned`. Without an entry the rule
decides, so removing a block gives access back where everyone may sign in. Only an existing account can
be added, by its email address or ID.

People without an account can be let in by the address or company they have at a sign-in provider. They then get
only this application. See
[Let people in without registering](sign-in-providers.md#let-people-in-without-registering).

The rule is checked when consent is shown, when it is given, when a code is exchanged, at each refresh
and by `/userinfo`. A change takes effect in its own transaction: whoever may no longer sign in loses open
requests, refresh families and saved consent of every client of this application. Other applications are
not touched. Getting access back needs new consent.

An access token that was already issued stays valid until it expires for a resource server that checks
only its signature, five minutes by default. `/userinfo` and `/introspect` refuse it at once; see
[Ending access](ending-access.md).

## Who is connected

*May sign in* and *is connected* are two different things. The access rule and its exceptions say who
**may** sign in. Somebody **is connected** once they signed in and gave consent, for as long as that consent
is valid.

Operators see both on the application's page under **People**, and on a person's page the applications that
person is connected to. Somebody who uses several clients of one application is listed once, with the date
of their oldest valid consent. That date does not mean that they used the application lately: see
[sign-in activity](authentication-operations.md) for that.

Withdrawing consent, losing access, suspending the account, and pausing or deleting the application or the
client all end the connection. When access comes back, the person appears again after giving new consent.

## Machines

A machine is a program that acts for itself and never for a person, for example an agent that sends
metrics. It belongs to one application and has its own ID, permissions and secret. It is no client and
no account, so it is never in the lists of clients, people or connected apps.

The program sends its secret to `/token` and gets a token for up to five minutes; see
[client credentials](oauth-token-exchange.md#machines). Permesi issues no token once the answer to a change below was
sent, and [`/introspect`](ending-access.md#what-ends-a-token) stops counting the earlier ones. An API that
checks only the signature accepts those until they expire.

- **Permissions** are scopes that the application defines itself. `openid` and the other protocol
  scopes are about people and are refused. When a client of the application has a scope too, people can
  get it. The machine gets it only if the request says `"shared_with_people": true`, because an API that
  checks nothing but the scope would take the machine for a person.
- **Secrets** start with `pms.`, followed by the ID of the secret and 256 random bits. Permesi shows a
  secret once and stores its SHA-256. A new one leaves the old one valid for a day, or for
  `keep_old_seconds` between 15 minutes and 7 days. Two are valid at most. Secrets do not expire on
  their own.
- **Stopping** a machine ends all its secrets. After starting again it needs a new one. Deleting is
  final, and its ID is never used again.
- **A leaked secret** names its own ID after `pms.`. Search the machines for that ID with `?q=`. Never
  send the secret itself, because addresses end up in the logs of proxies; Permesi refuses one it
  recognizes.

[Machines](machine-identities.md) shows a whole setup with an agent and a gateway.

Give each program its own machine. A shared one can't be stopped for one of them alone.

Adding a machine needs a recent sign-in, but the machine is not tied to it: it keeps working after the
operator signed out, was disabled or was deleted. When somebody misused the account of an operator, look
at what it added or changed:

1. End its access first: disable the operator and end its sessions.
2. List what the account did with machines since the misuse began. No page shows it, so ask the database, with the
   ID of the account and the time:

   ```sql
   SELECT l.created_at, l.action, a.name AS application, l.target_id AS machine, m.name
   FROM application_audit_log l
   LEFT JOIN applications a ON a.id = l.application_id
   LEFT JOIN application_machines m ON m.id = l.target_id
   WHERE l.actor_id = '<account ID>' AND l.created_at >= '<time>'
     AND l.action IN ('machine_create', 'machine_start', 'machine_scopes', 'machine_secret_create')
   ORDER BY l.created_at;
   ```

3. Delete machines that nobody knows. For the others, take away scopes that were added, and replace every
   secret that this account made: whoever saw it once can still use it. When you are not sure, stop the
   machine, which ends all its secrets.

## Pausing and deleting

Pausing (`disabled: true`) refuses every sign-in and ends open requests, refresh families and saved
consent. Clients, machines, scopes, people and secrets stay, and secrets work again after resuming.

Deleting is final. It takes along the clients, the machines, their secrets and everybody's access in one
transaction. The rows remain, so the application's ID, audience, client and machine IDs are never used again. The name becomes
free. A paused application can be deleted too, and nothing has to be removed first.

## API

The full contract is in [permesi.json](openapi/permesi.json). "Recent" means a sign-in within the last ten
minutes; without it the answer is `401 reauthentication_required` and nothing changes.

| Request | What it does | Recent |
| --- | --- | --- |
| `GET /v1/applications` | Lists applications, paused ones included | |
| `POST /v1/applications` | Creates an application with its first client; returns a confidential client's secret once | yes |
| `GET /v1/applications/{app_id}` | Reads one | |
| `PATCH /v1/applications/{app_id}` | Changes `name`, `access` or `disabled` | for `access` and for resuming |
| `DELETE /v1/applications/{app_id}` | Deletes it with everything it owns | yes |
| `GET /v1/applications/{app_id}/users` | Lists the exceptions to the access rule | |
| `GET /v1/applications/{app_id}/connections` | Lists the people who are [connected](#who-is-connected) | |
| `GET /v1/users/{id}/applications` | Lists the applications a person is connected to | |
| `POST /v1/applications/{app_id}/users` | Allows or blocks the account with this email address | yes |
| `PUT /v1/applications/{app_id}/users/{user_id}` | Allows or blocks one account | yes |
| `DELETE /v1/applications/{app_id}/users/{user_id}` | Removes an entry | yes |

Machines are below `/v1/applications/{app_id}/machines`:

| Request | What it does | Recent |
| --- | --- | --- |
| `GET …/machines` | Lists them; `q` is part of a name, or the whole ID of a machine or secret; `state` is `active` or `stopped` | |
| `POST …/machines` | Adds one with `name` and `scopes`; returns its secret once | yes |
| `GET …/machines/{id}` | Reads one with its secrets and the networks that used them | |
| `PATCH …/machines/{id}` | Changes `name` or `disabled` | for starting |
| `PUT …/machines/{id}/scopes` | Replaces its scopes; `expected_scopes` are the present ones, needed as soon as it has one | if one is added |
| `DELETE …/machines/{id}` | Deletes it | |
| `POST …/machines/{id}/secrets` | Makes a new secret; `expected_current` names the present one | yes |
| `DELETE …/machines/{id}/secrets/{secret_id}` | Ends a secret at once | |

`409` has a code that says why: `machine_limit`, `scope_shared_with_people`, `scopes_changed`, `secret_changed`,
`two_valid_secrets` or `machine_stopped`.

Clients, secrets and scopes are below the same address; see
[OAuth foundation](oauth-foundation.md#management-api). In the list of scopes, `used_by_clients` says that a
client of the application has the scope, so people can get it, and `used_by_machines` that a machine has it.
Pausing and revoking only take access away and must work at once, so they never wait for a password.

Creating one looks like this:

```json
{
  "name": "Shop",
  "access": "everyone",
  "client": {
    "client_type": "confidential",
    "redirect_uris": ["https://shop.example/callback"],
    "scopes": ["openid", "profile", "email"]
  }
}
```

The answer holds the application, the client and, for a confidential client, `credential` with the
secret. The audience is `<issuer>/apps/<application ID>`, with
the issuer from `PERMESI_OIDC_ISSUER`. It never changes, so while applications exist the server
refuses to start with [another issuer](oauth-foundation.md#issuer-host-and-migration).

Each change checks the operator again after taking its locks. When a designation or an account is
disabled first, a request that was already waiting changes nothing. Lock and handler deadlines are described
in [mutation deadlines](mutation-deadlines.md).

## Listings and size limits

Nothing limits how many applications, clients or people there are, and an application can have
thousands of machines, so no request may cost more as they grow. Each listing, and `GET /v1/me/sessions`, returns at most 50 rows, newest first:

```json
{"items": [], "next_cursor": null}
```

Send `next_cursor` back as `?after=` for the next page; it is `null` on the last one. The cursor is the ID of
the last row (the public `client_id` for clients, the account ID for people, the machine ID for machines) and counts only inside the
same list. An ID that is unknown, deleted or from another list answers `400`. When a row disappears while
someone is paging, start again without `after`. The session listing puts the requesting session first.

Lists that must be read whole have a fixed size instead, and machines a limit that you can set:

| Limit | Value |
| --- | --- |
| Name of an application, OAuth client, machine or security key | 255 characters without control characters |
| Redirect URIs of one client, scopes of one client or machine, scopes an application defines | 100 each |
| Machines of one application, stopped ones included | [5,000, or your setting](machine-identities.md#how-many-machines) |
| Passkeys and security keys of one account | 20 each |
| Email address | 255 characters |
| Request body, unless a route sets its own limit | 256 KiB |
| Operator bootstrap and elevation body | 8 KiB |

Application names are unique among applications that are not deleted.

## Console

Operators find applications under Platform admin → Applications (`/console/applications`). The page
for a new one asks for the name, who can sign in, the kind of client and its callback address, and shows
beside the form what people will see. Afterwards it shows the client ID, issuer, audience and, once, the
secret. An application has pages for Overview, Who can sign in, Clients, Machines and Scopes. The
Activity link opens [sign-in activity](sign-in-activity.md) filtered by this application.

The list of machines shows their state, permissions and last use, and finds one by its name, its ID or the ID of
one of its secrets. It can show only active or only stopped ones. The page of a machine changes its permissions, makes and ends secrets, stops and deletes it, and
lists the networks that got a token in the last 30 days. It also has ready settings for vmagent and Envoy Gateway,
without the secret. When people can get a permission too, the page says so and asks once more; the page of a client
shows which permissions a machine has.

When a change needs a recent sign-in, the dialog asks for the password and keeps what was entered.
Confirming the password never repeats the change by itself. Deleting asks for the exact name. One-time
secrets and passwords are cleared when the page is left and are never in addresses, storage or logs.

## Who changed what

Creating, changing and deleting applications, people's entries, OAuth clients, redirect addresses,
scopes, client secrets, machines and their secrets writes a row to `application_audit_log` in the same transaction: application,
actor, action, target and time. It holds IDs only, never names, addresses or secrets. Every change to who
may sign in and every change of a machine is recorded. Repeating another change to the same target within a minute adds no second row.
The daily cleanup removes rows after a year. The runtime role can add and read rows but not change or
delete them. There is no page or API for it yet; read it in the database.

## Tests

PostgreSQL tests cover both orders of a change of access against consent, code exchange, refresh and
`/userinfo`, operators disabled while their change waits, and that other applications keep working. Browser
tests (`just web-test-browser`) cover creating, pausing and deleting an application, adding people, the
password step, paging and that a person who is not an operator sees nothing. The
[scenario runner](oauth-scenarios.md) repeats the access rules against real replicas.
