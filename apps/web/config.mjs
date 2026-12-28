// Writes config.js, the settings that name an instance, into a finished web build.
//
//   node config.mjs <directory>    fails unless all four settings are given
//
// As a Trunk post_build hook it has no argument, uses Trunk's output directory, and does
// nothing unless all four are set. The build itself never contains any of them, so the same
// build serves every instance. All values are public.
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';

const settings = {
  api_base_url: process.env.PERMESI_API_BASE_URL,
  token_base_url: process.env.PERMESI_TOKEN_BASE_URL,
  client_id: process.env.PERMESI_CLIENT_ID,
  opaque_server_id: process.env.PERMESI_OPAQUE_SERVER_ID,
};
const directory = process.argv[2];
const missing = Object.keys(settings).filter(key => !settings[key]?.trim());
if (missing.length === 0) {
  // The API is the OIDC issuer and Genesis hands out admission tokens: both only over HTTPS.
  for (const key of ['api_base_url', 'token_base_url']) {
    const url = new URL(settings[key]);
    if (url.protocol !== 'https:' || url.origin !== settings[key]) {
      throw new Error(`${key} must be an https:// origin without a path`);
    }
  }
  const target = join(directory ?? process.env.TRUNK_STAGING_DIR, 'config.js');
  writeFileSync(target, `window.PERMESI_CONFIG = ${JSON.stringify(settings, null, 2)};\n`);
} else if (directory) {
  throw new Error(`config.js needs ${missing.join(', ')}`);
}
