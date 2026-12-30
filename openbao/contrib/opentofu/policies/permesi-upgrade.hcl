# The upgrade Job reads its database login and nothing else.
path "database/creds/permesi-upgrade" { capabilities = ["read"] }

# Ends its token, and the database login with it, as soon as the upgrade is done.
path "auth/token/revoke-self" { capabilities = ["update"] }
