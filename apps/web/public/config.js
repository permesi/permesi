// Settings of this instance. The web app does not start until all four have a value.
// Everything here is public: never put a secret in this file.
//
// api_base_url      https:// origin of Permesi, the same as its PERMESI_OIDC_ISSUER
// token_base_url    https:// origin of Genesis
// client_id         ID of this web app in Genesis (a UUID)
// opaque_server_id  the same value as Permesi's PERMESI_OPAQUE_SERVER_ID
window.PERMESI_CONFIG = {
  api_base_url: "",
  token_base_url: "",
  client_id: "",
  opaque_server_id: "",
};
