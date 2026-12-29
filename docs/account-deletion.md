# Deleting an account

Everybody can delete their own account under **Data & privacy**. It needs the password or a passkey from the last ten minutes;
signing in with an outside provider is not enough. An administrator can delete somebody else's account through the API.
Both ways run the same code, and no record of earlier sign-ins or approvals prevents it.

| Request | Who | Answers |
| --- | --- | --- |
| `DELETE /v1/me` | The person, with a recent password or passkey | `204`; `401` with `reauthentication_required`; `409` with `last_operator` |
| `DELETE /v1/users/{id}` | Global permission to delete users, with a recent password or passkey | `204`; `404`; `409` for an enabled platform operator |

**Platform operators:** the last operator who can sign in can't delete their account, because nobody could run the instance
afterwards. Two operators who leave at the same moment are handled one after the other. An operator's account can't be deleted by somebody
else until another operator [ended the designation](operator-designation.md).

## What is deleted

Everything that belongs to the account goes in one transaction: email address, name, password record, passkeys, security keys,
authenticator and recovery codes, sessions, connections to [sign-in providers](sign-in-providers.md), public profile and keys, sign-in
activity, roles, access to applications, approvals with their codes, tokens and refresh history, and mail that was queued or sent.
A message that is being sent at that moment loses its row a day later.

**Pictures:** the files of the current picture are queued and removed by the background worker, usually within a minute. Shared caches can show it for at
most 6 more minutes. The files of a picture that an operator removed earlier stay for the
[review period](public-identity.md#removing-one-accounts-image), 30 days by default.

**Applications:** they can't use or renew their access any more. An access token is refused by Permesi at once, but an application that only checks the
signature accepts it until it expires, 5 minutes by default. Applications with a
[sign-out address](ending-access.md#be-told-when-access-ends) are told to end their sessions of the person. What an application stored itself is not in Permesi's hands.

## What stays, and for how long

Records that others rely on stay with account IDs instead of names. An ID is random, is never given to another account, and without the account
leads to nobody. Applications know the same ID as `sub`, so a person who signs up again is a new user to them.

| Record | Why | Kept |
| --- | --- | --- |
| Who deleted which account | Proof of the deletion | 1 year |
| Changes to roles, profile fields and published keys, suspensions | Answering questions about an incident | 1 year after the event |
| Addresses and companies that operators let in or removed | Who gave whom access | 1 year after the event |
| Removed pictures and withdrawn usernames, the latter with the name | Answering a complaint | 1 year after the event |
| Blocked pictures, as a hash of the file | They stay blocked, whoever uploaded them first | Until unblocked |
| Who became or stopped being a platform operator, or opened the infrastructure pages | Decides who may approve the next one | As long as the instance |
| What the person did as an operator: network limits and bans, switches, applications, signing everybody out | History of the instance | As long as that history |
| Messages to applications that the access ended, with the account ID | Applications end their own sessions | Until delivered, 1 day at most |
| The public username, without the account | Nobody can pose as the previous owner | 90 days |

An address that an operator listed to [let somebody in](sign-in-providers.md#let-people-in-without-registering) stays on that list
until an operator removes it, because the list is the operator's. With it the person could come in again, as a new user.

Raised network limits and bans keep working after the operator who set them left; the console then shows no name.

Backups still hold a deleted account until they are thrown away, and a restore brings it back. Compare `user_deletion_audit_log` with
the restored database and delete those accounts again.
