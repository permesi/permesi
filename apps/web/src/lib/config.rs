//! Settings of this instance, read from `config.js` when the page loads.
//!
//! The build contains no address or name of any instance, so one build serves them all. Every
//! host puts its own `config.js` beside it. A build without one refuses to start and names
//! what is missing: guessing would send people's sign-ins to somebody else's server.

/// The settings that name an instance. All of them are public.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppConfig {
    /// Origin of Permesi, which is also the OIDC issuer.
    pub api_base_url: String,
    /// Origin of Genesis, which gives out admission tokens.
    pub token_base_url: String,
    /// This web app's client ID in Genesis.
    pub client_id: String,
    /// Must equal the server's `PERMESI_OPAQUE_SERVER_ID`, or no password works.
    pub opaque_server_id: String,
}

impl AppConfig {
    /// Reads the settings. The application starts only after [`Self::missing`] found nothing.
    #[must_use]
    pub fn load() -> Self {
        Self::from_values(runtime_value)
    }

    /// Takes the settings from `read`, without surrounding blanks.
    fn from_values(read: impl Fn(&str) -> Option<String>) -> Self {
        let value = |key| read(key).unwrap_or_default().trim().to_owned();
        Self {
            api_base_url: value("api_base_url"),
            token_base_url: value("token_base_url"),
            client_id: value("client_id"),
            opaque_server_id: value("opaque_server_id"),
        }
    }

    /// Names of the settings that `config.js` leaves out.
    #[must_use]
    pub fn missing(&self) -> Vec<&'static str> {
        [
            ("api_base_url", &self.api_base_url),
            ("token_base_url", &self.token_base_url),
            ("client_id", &self.client_id),
            ("opaque_server_id", &self.opaque_server_id),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.is_empty().then_some(key))
        .collect()
    }
}

#[cfg(target_arch = "wasm32")]
fn runtime_value(key: &str) -> Option<String> {
    use wasm_bindgen::JsValue;

    let window = web_sys::window()?;
    let config = js_sys::Reflect::get(&window, &JsValue::from_str("PERMESI_CONFIG")).ok()?;
    if !config.is_object() {
        return None;
    }
    js_sys::Reflect::get(&config, &JsValue::from_str(key))
        .ok()?
        .as_string()
}

#[cfg(not(target_arch = "wasm32"))]
fn runtime_value(_key: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::AppConfig;

    #[test]
    fn settings_come_from_the_page_without_blanks() {
        let config = AppConfig::from_values(|key| Some(format!(" {key}-value ")));
        assert_eq!(config.api_base_url, "api_base_url-value");
        assert_eq!(config.token_base_url, "token_base_url-value");
        assert_eq!(config.client_id, "client_id-value");
        assert_eq!(config.opaque_server_id, "opaque_server_id-value");
        assert_eq!(config.missing(), [""; 0]);
    }

    #[test]
    fn missing_settings_are_named_and_never_replaced() {
        let config = AppConfig::from_values(|key| match key {
            "api_base_url" => Some("https://auth.example.test".to_owned()),
            "client_id" => Some("  ".to_owned()),
            _ => None,
        });
        assert_eq!(
            config.missing(),
            ["token_base_url", "client_id", "opaque_server_id"]
        );
        assert_eq!(config.token_base_url, "");
        assert_eq!(AppConfig::default().missing().len(), 4);
    }
}
