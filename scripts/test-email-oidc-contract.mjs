import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";

function requireThat(condition, failure) {
  if (!condition) throw new Error(failure);
}

// Register disposable client metadata only. The owning user already exists
// through normal signup and verification; no session or grant is seeded.
export async function assertOAuthContract({ request, email, web, api }) {
  requireThat(/^fixture-[0-9a-f]{32}@permesi\.test$/.test(email), "Invalid synthetic fixture identity.");
  const registered = `${web}/fixture-callback`;
  const id = execFileSync("podman", ["exec", "-i", "postgres-permesi", "psql", "-U", "postgres",
    "-d", "permesi", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", `email=${email}`, "-v", `callback=${registered}`], {
    input: `
      WITH tenant AS (
        INSERT INTO organizations (slug, name, created_by)
        SELECT 'email-fixture', 'Email fixture', id FROM users WHERE email=:'email' AND status='active'
        RETURNING id
      ), project AS (
        INSERT INTO projects (org_id, slug, name)
        SELECT id, 'email-fixture', 'Email fixture' FROM tenant RETURNING id
      ), environment AS (
        INSERT INTO environments (project_id, slug, name)
        SELECT id, 'email-fixture', 'Email fixture' FROM project RETURNING id
      ), app AS (
        INSERT INTO applications (environment_id, name)
        SELECT id, 'Email fixture' FROM environment RETURNING id
      ), client AS (
        INSERT INTO oauth_clients (application_id, name, client_type)
        SELECT id, 'Email fixture', 'public' FROM app RETURNING id, client_id
      ), redirect AS (
        INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri)
        SELECT id, :'callback' FROM client RETURNING client_id
      )
      SELECT client.client_id FROM client JOIN redirect ON redirect.client_id=client.id;
    `,
    timeout: 5000, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
  }).trim();
  requireThat(/^[\da-f-]{36}$/.test(id), "Expected one registered fixture client.");

  // Use the ordinary protocol error path: only a byte-exact callback may
  // receive an OAuth response, and its issuer must be the canonical API origin.
  const state = randomUUID();
  const authorize = redirect => request(`/authorize?${new URLSearchParams({
    client_id: id, redirect_uri: redirect, response_type: "unsupported", state,
  })}`, api);
  const trusted = await authorize(registered);
  const location = new URL(trusted.headers.location ?? web);
  requireThat(trusted.status === 303 && `${location.origin}${location.pathname}` === registered &&
    !location.hash && location.searchParams.get("error") === "unsupported_response_type" &&
    location.searchParams.get("state") === state && location.searchParams.get("iss") === api,
  "Registered callback did not receive the exact canonical OAuth response.");
  for (const changed of [`${registered}/`, `${registered}?extra=1`, `${web}/console/fixture-callback`]) {
    const denied = await authorize(changed);
    requireThat(denied.status === 400 && !denied.headers.location, "Unregistered callback received an OAuth redirect.");
  }
  return 4;
}
