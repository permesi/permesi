//! The configuration that Envoy Gateway makes of a `SecurityPolicy`, written down by hand.
//!
//! It follows `internal/xds/translator/{jwt,authorization}.go` of Envoy Gateway: one JWT filter whose
//! provider every route names, the checked claims as metadata, and an RBAC matcher for each route
//! that refuses what no rule allows. `/write` wants a machine with the scope, `/read` the scope,
//! and `/open` checks nothing. The identity header of the caller is removed before all of it, as a
//! `ClientTrafficPolicy` with early header changes does.

use super::IDENTITY;
use crate::error::{Failure, Result, Safe};
use serde_json::{Value, json};
use url::Url;

const FILTERS: &str = "type.googleapis.com/envoy.extensions.filters.http";

/// What differs between two runs.
pub struct Gateway<'a> {
    pub port: u16,
    /// Where the service behind the gateway listens.
    pub behind: u16,
    pub issuer: &'a str,
    pub ca: &'a str,
    pub audience: &'a str,
    pub scope: &'a str,
    /// `cacheDuration` of the keys.
    pub key_seconds: i64,
}

/// The whole static configuration as JSON, which is YAML too.
pub fn config(gateway: &Gateway<'_>) -> Result<String> {
    let issuer = Url::parse(gateway.issuer).safe("Invalid generated issuer.")?;
    let issuer_port = issuer
        .port()
        .ok_or_else(|| Failure::harness("The generated issuer has no port."))?;
    let write = ["/write", "/api/v1/write"].map(|path| {
        route(
            path,
            Some(json!({"and_matcher": {"predicate": [
                scope(gateway.scope),
                claim("principal_kind", &json!({"string_match": {"exact": "machine"}})),
            ]}})),
        )
    });
    let [write, remote_write] = write;
    let config = json!({"static_resources": {
        "listeners": [{
            "name": "http",
            "address": socket(gateway.port),
            "filter_chains": [{"filters": [{
                "name": "envoy.filters.network.http_connection_manager",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                    "stat_prefix": "http",
                    "early_header_mutation_extensions": [{
                        "name": "envoy.http.early_header_mutation.header_mutation",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation",
                            "mutations": [{"remove": IDENTITY}],
                        },
                    }],
                    "http_filters": [
                        jwt(gateway),
                        {"name": "envoy.filters.http.rbac", "typed_config": {"@type": format!("{FILTERS}.rbac.v3.RBAC")}},
                        {"name": "envoy.filters.http.router", "typed_config": {"@type": format!("{FILTERS}.router.v3.Router")}},
                    ],
                    "route_config": {"virtual_hosts": [{
                        "name": "all",
                        "domains": ["*"],
                        "routes": [write, remote_write, route("/read", Some(scope(gateway.scope))), route("/open", None)],
                    }]},
                },
            }]}],
        }],
        "clusters": [
            {"name": "behind", "type": "STATIC", "load_assignment": endpoint("behind", gateway.behind)},
            {
                "name": "keys",
                "type": "STATIC",
                "load_assignment": endpoint("keys", issuer_port),
                "transport_socket": {
                    "name": "envoy.transport_sockets.tls",
                    "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                        "sni": "localhost",
                        "common_tls_context": {
                            // Without it Envoy stops at TLS 1.2 and refuses the P-256 certificate.
                            "tls_params": {"tls_maximum_protocol_version": "TLSv1_3"},
                            "validation_context": {
                            "trusted_ca": {"inline_string": gateway.ca},
                            "match_typed_subject_alt_names": [{"san_type": "DNS", "matcher": {"exact": "localhost"}}],
                        }},
                    },
                },
            },
        ],
    }});
    Ok(config.to_string())
}

fn jwt(gateway: &Gateway<'_>) -> Value {
    json!({"name": "envoy.filters.http.jwt_authn", "typed_config": {
        "@type": format!("{FILTERS}.jwt_authn.v3.JwtAuthentication"),
        "providers": {"permesi": {
            "issuer": gateway.issuer,
            "audiences": [gateway.audience],
            "payload_in_metadata": "permesi",
            "claim_to_headers": [{"header_name": IDENTITY, "claim_name": "sub"}],
            "forward": true,
            "from_headers": [{"name": "Authorization", "value_prefix": "Bearer "}],
            "normalize_payload_in_metadata": {"space_delimited_claims": ["scope", "scp"]},
            "remote_jwks": {
                "http_uri": {
                    "uri": format!("{}/.well-known/jwks.json", gateway.issuer),
                    "cluster": "keys",
                    "timeout": "10s",
                },
                "cache_duration": format!("{}s", gateway.key_seconds),
                "async_fetch": {},
            },
        }},
        "requirement_map": {"permesi": {"provider_name": "permesi"}},
    }})
}

/// A path that goes to the service behind the gateway if `rule` allows it, or always without a rule.
fn route(path: &str, rule: Option<Value>) -> Value {
    let action = |action: &str| {
        json!({"action": {
            "name": action,
            "typed_config": {"@type": "type.googleapis.com/envoy.config.rbac.v3.Action", "name": action, "action": action},
        }})
    };
    let mut route = json!({"match": {"path": path}, "route": {"cluster": "behind"}});
    if let (Some(rule), Some(route)) = (rule, route.as_object_mut()) {
        route.insert(
            "typed_per_filter_config".into(),
            json!({
                "envoy.filters.http.jwt_authn": {
                    "@type": format!("{FILTERS}.jwt_authn.v3.PerRouteConfig"),
                    "requirement_name": "permesi",
                },
                "envoy.filters.http.rbac": {
                    "@type": format!("{FILTERS}.rbac.v3.RBACPerRoute"),
                    "rbac": {"matcher": {
                        "matcher_list": {"matchers": [{"predicate": rule, "on_match": action("ALLOW")}]},
                        "on_no_match": action("DENY"),
                    }},
                },
            }),
        );
    }
    route
}

/// The scope is in `scope` or `scp`; both are lists by now.
fn scope(name: &str) -> Value {
    let one = json!({"list_match": {"one_of": {"string_match": {"exact": name}}}});
    json!({"or_matcher": {"predicate": [claim("scope", &one), claim("scp", &one)]}})
}

fn claim(name: &str, value: &Value) -> Value {
    json!({"single_predicate": {
        "input": {"name": "claim", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput",
            "filter": "envoy.filters.http.jwt_authn",
            "path": [{"key": "permesi"}, {"key": name}],
        }},
        "custom_match": {"name": "claim_matcher", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata",
            "value": value,
        }},
    }})
}

fn socket(port: u16) -> Value {
    json!({"socket_address": {"address": "127.0.0.1", "port_value": port}})
}

fn endpoint(name: &str, port: u16) -> Value {
    json!({"cluster_name": name, "endpoints": [{"lb_endpoints": [{"endpoint": {"address": socket(port)}}]}]})
}
