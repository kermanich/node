//! What Envoy has to know so that programs here reach `http` and `grpc` services: one listener for
//! each port of a service, one route table with the weights, one cluster for each version. Pure.
//!
//! Compared with Envoy Gateway and Istio (see `spec2.md`, section 7): the same order of updates,
//! clusters before the routes that name them and away again only after. Different: files instead of a
//! connection, so that Envoy can start again while the agent is down.
use crate::{traffic::Share, unpack::hex};
use kermanich_model::Id;
use kermanich_proto::node::{HttpCounts, Service};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::Ipv4Addr};

/// Ports inside the proxy's own network for listeners of services.
pub const FIRST_PORT: u16 = 10_000;
pub const LAST_PORT: u16 = 59_999;
pub const INSIDE: &str = "/etc/edge";

/// One port of a service that Envoy serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub service: Id,
    pub port: u16,
    pub grpc: bool,
    pub shares: Vec<Share>,
}
impl Port {
    pub fn key(&self) -> String {
        format!("{}-{}", self.service, self.port)
    }
    pub fn cluster(&self, version: &str) -> String {
        let kind = if self.grpc { "g" } else { "s" };
        format!("{kind}-{}-{}", self.key(), &hex(&Sha256::digest(version))[..12])
    }
    /// The part of a route that says where to: cluster or clusters by weight.
    pub fn to(&self, more: Value) -> Value {
        let mut r = more;
        let parts: Vec<Value> = (self.shares.iter())
            .map(|s| json!({"name": self.cluster(&s.version), "weight": s.weight}))
            .collect();
        match parts.len() {
            0 => r["cluster"] = json!("nobody"),
            1 => r["cluster"] = parts[0]["name"].clone(),
            _ => r["weighted_clusters"] = json!({"clusters": parts}),
        }
        r
    }
}
pub fn is_ours(s: &Service, i: usize) -> bool {
    matches!(s.ports[i].protocol.as_str(), "http" | "grpc") && !s.ports[i].udp
}

pub fn version_of(resources: &Value) -> String {
    hex(&Sha256::digest(resources.to_string()))[..16].to_owned()
}
/// A file that Envoy reads, with the hash of its content as version.
pub fn file(resources: Value) -> (String, Vec<u8>) {
    let v = version_of(&resources);
    let f = json!({"version_info": v, "resources": resources});
    (v, f.to_string().into_bytes())
}
/// Envoy looks at such a file when another one takes its name.
pub fn source(name: &str) -> Value {
    json!({"path_config_source": {"path": format!("{INSIDE}/{name}.json")}, "resource_api_version": "V3"})
}

pub fn endpoints(cluster: &str, to: &[(Ipv4Addr, u16)]) -> Value {
    let one = |(a, p): &(Ipv4Addr, u16)| json!({"endpoint": {"address": {"socket_address": {"address": a.to_string(), "port_value": p}}}});
    json!([{
        "@type": "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment",
        "cluster_name": cluster,
        "endpoints": [{"lb_endpoints": to.iter().map(one).collect::<Vec<_>>()}],
    }])
}
pub fn cluster(name: &str) -> Value {
    // Many programs close an idle connection after 5 s, some after 2. A request that is sent at that
    // moment fails, so we are faster.
    let mut http = json!({
        "@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
        "common_http_protocol_options": {"idle_timeout": "1.500s"},
        "explicit_http_config": {"http_protocol_options": {}},
    });
    if name.starts_with("g-") {
        http["common_http_protocol_options"]["idle_timeout"] = json!("300s");
        http["explicit_http_config"] = json!({"http2_protocol_options": {}});
    }
    json!({
        "@type": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
        "name": name, "type": "EDS", "connect_timeout": "2s", "lb_policy": "LEAST_REQUEST",
        "eds_cluster_config": {"eds_config": source(name)},
        // The agent decides who is ready.
        "common_lb_config": {"healthy_panic_threshold": {"value": 0}},
        // Envoy's own limit of 1,024 would refuse requests that the copies can take.
        "circuit_breakers": {"thresholds": [{"max_connections": 50_000, "max_pending_requests": 50_000,
            "max_requests": 50_000, "max_retries": 1_000}]},
        "typed_extension_protocol_options": {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": http},
    })
}
pub fn route_table(name: &str, hosts: &Value) -> Value {
    json!([{
        "@type": "type.googleapis.com/envoy.config.route.v3.RouteConfiguration",
        "name": name, "virtual_hosts": hosts,
        // We keep the order ourselves. A route without its cluster answers 503 and refuses nothing.
        "validate_clusters": false,
    }])
}
pub fn routes(p: &Port) -> Value {
    let route = p.to(json!({
        // How long a request may take is up to the two programs.
        "timeout": "0s",
        // Only when no connection could be made, so the program cannot have seen the request.
        "retry_policy": {"retry_on": "connect-failure", "num_retries": 1,
            "host_selection_retry_max_attempts": 5,
            "retry_host_predicate": [{"name": "previous", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate"}}]},
        "upgrade_configs": [{"upgrade_type": "websocket"}],
    }));
    json!([{"name": "all", "domains": ["*"], "routes": [{"match": {"prefix": "/"}, "route": route}]}])
}
fn routes_from(name: &str) -> Value {
    json!({"route_config_name": name, "config_source": source(name)})
}

/// What counts as an error, also in `numbers.rs` of the contract.
const SERVER_FAULTS: [&str; 6] =
    ["UNKNOWN", "DEADLINE_EXCEEDED", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS"];
const CLIENT_FAULTS: [&str; 8] = [
    "INVALID_ARGUMENT",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "UNAUTHENTICATED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "OUT_OF_RANGE",
];
/// Counts each request once, when it has ended, under the cluster that answered it.
fn counted(grpc: bool) -> Value {
    let tags = json!([{"name": "c", "value_format": "%UPSTREAM_CLUSTER%"}]);
    let count = |name: &str, filter: Option<Value>| {
        let mut l = json!({"name": name, "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.access_loggers.stats.v3.Config",
            "stat_prefix": "kerm",
            "counters": [{"stat": {"name": name, "tags": tags}, "value_fixed": 1}],
        }});
        match filter {
            Some(f) => l["filter"] = f,
            None => {
                l["typed_config"]["histograms"] = json!([{"stat": {"name": "took", "tags": tags},
                    "unit": "Milliseconds", "value_format": "%DURATION%"}]);
            }
        }
        l
    };
    let code = |op: &str, n: u16| json!({"status_code_filter": {"comparison": {"op": op, "value": {"default_value": n, "runtime_key": "none"}}}});
    let mut bad = vec![
        code("GE", 500),
        json!({"response_flag_filter": {"flags": ["UC", "UR", "UT", "LR", "UPE", "UF", "URX", "SI"]}}),
    ];
    let mut client = vec![json!({"and_filter": {"filters": [code("GE", 400), code("LE", 499)]}})];
    if grpc {
        // The edge carries both kinds, and Envoy calls a plain answer 200 without a status `UNKNOWN`.
        let status = |of: &[&str]| {
            json!({"and_filter": {"filters": [
                {"header_filter": {"header": {"name": "content-type",
                    "string_match": {"prefix": "application/grpc"}}}},
                {"grpc_status_filter": {"statuses": of}},
            ]}})
        };
        bad.push(status(&SERVER_FAULTS));
        client.push(status(&CLIENT_FAULTS));
    }
    json!([
        count("ended", None),
        count("failed", Some(json!({"or_filter": {"filters": bad}}))),
        count(
            "client",
            Some(match client.len() {
                1 => client.remove(0),
                _ => json!({"or_filter": {"filters": client}}),
            })
        ),
    ])
}
/// The part that all our listeners share. `table` names the routes.
pub fn manager(table: &str, grpc: bool, more: Value) -> Value {
    let mut m = json!({
        "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
        "stat_prefix": table,
        "codec_type": "AUTO",
        "rds": routes_from(table),
        "access_log": counted(grpc),
        "http_filters": [{"name": "router", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
            "suppress_envoy_headers": true}}],
    });
    for (k, v) in more.as_object().into_iter().flatten() {
        m[k] = v.clone();
    }
    json!({"name": "http", "typed_config": m})
}
pub fn listener(p: &Port, at: u16) -> Value {
    let table = format!("r-{}", p.key());
    // Between our own programs nothing is changed on the way.
    let m = manager(
        &table,
        p.grpc,
        json!({
            "use_remote_address": false, "skip_xff_append": true, "generate_request_id": false,
            "server_header_transformation": "PASS_THROUGH", "stream_idle_timeout": "0s",
            "upgrade_configs": [{"upgrade_type": "websocket"}],
            "http_protocol_options": {"accept_http_10": true},
        }),
    );
    json!({
        "@type": "type.googleapis.com/envoy.config.listener.v3.Listener",
        "name": format!("i-{}", p.key()),
        "address": {"socket_address": {"address": "0.0.0.0", "port_value": at}},
        "per_connection_buffer_limit_bytes": 32768,
        // The copy sees the caller and not us. Needs `CAP_NET_RAW` and the rules in `traffic.rs`.
        "listener_filters": [{"name": "source", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.listener.original_src.v3.OriginalSrc"}}],
        "filter_chains": [{"filters": [m]}],
    })
}

/// Reads `/stats/prometheus`: counts by cluster. `active` comes from elsewhere.
pub fn counts(text: &str) -> BTreeMap<String, HttpCounts> {
    let mut out: BTreeMap<String, HttpCounts> = BTreeMap::new();
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((name, rest)) = l.split_once('{') else { continue };
        let Some((labels, n)) = rest.rsplit_once("} ") else { continue };
        let label = |k: &str| {
            labels.split(',').find_map(|p| p.strip_prefix(k)?.strip_prefix("=\"")?.strip_suffix('"'))
        };
        let (Some(c), Ok(n)) = (label("c"), n.trim().parse::<u64>()) else { continue };
        let c = out.entry(c.to_owned()).or_default();
        match name {
            "envoy_kerm_ended" => c.requests = n,
            "envoy_kerm_failed" => c.errors = n,
            "envoy_kerm_client" => c.client_errors = n,
            // Finer than a millisecond says nothing here.
            "envoy_kerm_took_bucket" => {
                let bound = |b: &str| if b == "+Inf" { Some(u32::MAX) } else { b.parse::<u32>().ok() };
                if let Some(b) = label("le").and_then(bound) {
                    c.millis.push((b, n));
                }
            }
            _ => {}
        }
    }
    out
}
/// Values of `cluster.<name>.upstream_rq_active` in `/stats`.
pub fn active(text: &str) -> BTreeMap<String, u64> {
    let one = |l: &str| {
        let (name, n) = l.strip_prefix("cluster.")?.split_once(".upstream_rq_active: ")?;
        Some((name.to_owned(), n.trim().parse().ok()?))
    };
    text.lines().filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn port(shares: &[(&str, u64)]) -> Port {
        let shares = shares
            .iter()
            .map(|(v, weight)| Share { version: (*v).into(), weight: *weight, copies: vec![] })
            .collect();
        Port { service: Id::from_parts(1, 1), port: 80, grpc: false, shares }
    }
    #[test]
    fn one_cluster_or_several() {
        let one = port(&[("v1", 3)]);
        assert_eq!(one.to(json!({}))["cluster"], one.cluster("v1"));
        let two = port(&[("v1", 95), ("v2", 5)]).to(json!({"timeout": "0s"}));
        let l = two["weighted_clusters"]["clusters"].as_array().unwrap();
        assert_eq!((l[0]["weight"].as_u64(), l[1]["weight"].as_u64()), (Some(95), Some(5)));
        assert_eq!(two["timeout"], "0s");
        assert_eq!(port(&[]).to(json!({}))["cluster"], "nobody");
        assert_ne!(one.cluster("v1"), Port { grpc: true, ..one.clone() }.cluster("v1"));
    }
    #[test]
    fn the_same_content_is_the_same_version() {
        let (a, b) = (file(endpoints("x", &[(Ipv4Addr::LOCALHOST, 1)])), file(endpoints("x", &[])));
        assert_ne!(a.0, b.0);
        assert_eq!(a, file(endpoints("x", &[(Ipv4Addr::LOCALHOST, 1)])));
    }
    #[test]
    fn reads_counts() {
        let t = "# TYPE envoy_kerm_ended counter\nenvoy_kerm_ended{c=\"s-a\"} 12\nenvoy_kerm_failed{c=\"s-a\"} 2\n\
            envoy_kerm_ended{c=\"-\"} 1\nenvoy_kerm_took_bucket{c=\"s-a\",le=\"0.5\"} 1\n\
            envoy_kerm_took_bucket{c=\"s-a\",le=\"5\"} 7\nenvoy_kerm_took_bucket{c=\"s-a\",le=\"+Inf\"} 12\nrubbish\n";
        let c = counts(t);
        let a = &c["s-a"];
        assert_eq!(
            (a.requests, a.errors, a.client_errors, &a.millis[..]),
            (12, 2, 0, &[(5, 7), (u32::MAX, 12)][..])
        );
        assert_eq!(
            active("cluster.s-a.upstream_rq_active: 3\ncluster.x: 1\n"),
            [("s-a".to_owned(), 3)].into()
        );
    }
}
