// Trunk post_build hook: adds the Content-Security-Policy to the release page.
//
// Trunk writes one inline script that starts the application, and its text changes with every
// build. The policy names that script by its hash, so an injected script does not run.
// It is part of the page because the same build is served by nginx and by static hosts.
// `connect-src` stays open: the API address is only known at runtime, from config.js.
// Framing cannot be forbidden in a page; `_headers` and `security-headers.conf` do that.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';

// The optional human check, whose script the page adds only when the server asks for it. It is
// always allowed, because the same build serves deployments with and without it.
const challenges = 'https://challenges.cloudflare.com';

if (process.env.TRUNK_PROFILE === 'release') {
  const page = join(process.env.TRUNK_STAGING_DIR, 'index.html');
  const html = readFileSync(page, 'utf8');
  const hashes = [...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)]
    .map(([, text]) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`);
  const charset = '<meta charset="utf-8" />';
  if (hashes.length !== 1 || !html.includes(charset)) {
    throw new Error(`expected one inline script and a charset in ${page}, found ${hashes.length} scripts`);
  }
  const policy = [
    `script-src 'self' 'wasm-unsafe-eval' ${hashes[0]} ${challenges}`,
    `frame-src ${challenges}`,
    "object-src 'none'",
    "base-uri 'self'",
  ].join('; ');
  writeFileSync(page, html.replace(charset,
    `${charset}\n    <meta http-equiv="Content-Security-Policy" content="${policy}" />`));
}
