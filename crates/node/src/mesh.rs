//! What Envoy has to know so that programs here reach `http` and `grpc` services: one listener for
//! each port of a service, one route table with the weights, one cluster for each version. Pure.
//!
//! Compared with Envoy Gateway and Istio (see `spec2.md`, section 7): the same order of updates,
//! clusters before the routes that name them and away again only after. Different: files instead of a
//! connection, so that Envoy can start again while the agent is down.
use crate::{traffic::Share, unpack::hex};
use kermanich_model::Id;
use kermanich_proto::node::{HttpCounts, Service, Tracing};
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
/// A machine without power does not refuse, it is silent. Then another copy gets the request. The kernel over there
/// answers and not the program, so this is about the way and not about how busy a copy is. It has to be well below
/// the patience of a caller, or the second attempt helps nobody: with 1 s callers that wait for 1 s got nothing.
const CONNECT: &str = "0.300s";
/// `TCP_USER_TIMEOUT`: how long the machine on the other side may leave our packets unanswered, in
/// milliseconds. Its kernel answers also for a program that takes long or hangs. The same time after
/// which the agents count a silent machine as gone.
const UNANSWERED: u64 = 3000;
fn patience() -> Value {
    json!({"description": "TCP_USER_TIMEOUT", "level": 6, "name": 18, "int_value": UNANSWERED, "state": "STATE_PREBIND"})
}
/// A copy that fails again and again gets no requests for 10 s, then for 20 s, at most for a minute.
/// Never more than half of the copies of a version: where most fail, the copies are not the reason, and
/// the others must not drown. So a copy that is alone always stays.
fn failing() -> Value {
    json!({
        // Answers 502, 503, 504 and `UNAVAILABLE`, no connection, and broken before an answer. Not counted
        // apart (`split_external_local_origin_errors`): there each new connection that works starts the
        // count again, so a copy that takes a request and breaks was never found.
        "consecutive_gateway_failure": 5, "enforcing_consecutive_gateway_failure": 100,
        "consecutive_5xx": 10, "enforcing_consecutive_5xx": 100,
        // Comparing copies by statistics is for the rollout to do.
        "enforcing_success_rate": 0, "enforcing_local_origin_success_rate": 0,
        "interval": "1s", "base_ejection_time": "10s", "max_ejection_time": "60s",
        "max_ejection_percent": 50,
    })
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
        "name": name, "type": "EDS", "connect_timeout": CONNECT, "lb_policy": "LEAST_REQUEST",
        "eds_cluster_config": {"eds_config": source(name)},
        // The agent decides who is ready.
        "common_lb_config": {"healthy_panic_threshold": {"value": 0}},
        // Envoy's own limit of 1,024 would refuse requests that the copies can take.
        "circuit_breakers": {"thresholds": [{"max_connections": 50_000, "max_pending_requests": 50_000,
            "max_requests": 50_000, "max_retries": 1_000,
            // So that attempts cannot multiply an outage: of all requests that are open now, one in five
            // may be a second attempt.
            "retry_budget": {"budget_percent": {"value": 20}, "min_retry_concurrency": 10}}]},
        "outlier_detection": failing(),
        "upstream_bind_config": {"socket_options": [patience()]},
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
/// When a request may go to another copy. Always: when no byte of it was sent, or when the program itself
/// said that it did not begin (HTTP/2: `REFUSED_STREAM`, or a number above that of its `GOAWAY`).
const NOT_SEEN: &str = "connect-failure,refused-stream,reset-before-request";
/// These ask for nothing but an answer (RFC 9110, 9.2.1), so they may also be sent again when the
/// connection broke before an answer began. An answer is never thrown away, whatever it says.
const ONLY_READS: &str = "GET|HEAD|OPTIONS";
/// One route for requests that only read, and one for all others, which includes every gRPC call.
pub fn both_ways(matches: &Value, route: &Value) -> [Value; 2] {
    let one = |reads: bool| {
        let (mut m, mut r) = (matches.clone(), route.clone());
        let on = if reads { format!("{NOT_SEEN},reset") } else { NOT_SEEN.into() };
        if reads {
            m["headers"] =
                json!([{"name": ":method", "string_match": {"safe_regex": {"regex": ONLY_READS}}}]);
        }
        // One more attempt and not two: the budget counts what is open at one moment, so it does not hold
        // back programs that fail within a millisecond. With one, an outage arrives at most twice.
        r["retry_policy"] = json!({"retry_on": on, "num_retries": 1, "host_selection_retry_max_attempts": 5,
            "retry_host_predicate": [{"name": "previous", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate"}}]});
        json!({"match": m, "route": r})
    };
    [one(true), one(false)]
}
pub fn routes(p: &Port) -> Value {
    let route = p.to(json!({
        // How long a request may take is up to the two programs.
        "timeout": "0s",
        "upgrade_configs": [{"upgrade_type": "websocket"}],
    }));
    json!([{"name": "all", "domains": ["*"], "routes": both_ways(&json!({"prefix": "/"}), &route)}])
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
/// Cluster of the place that takes spans. It only exists while there is one.
pub const SPANS: &str = "spans";
pub fn spans_cluster(t: &Tracing) -> Value {
    let http = if t.http { "http_protocol_options" } else { "http2_protocol_options" };
    let mut c = json!({
        "@type": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
        "name": SPANS, "type": "STRICT_DNS", "connect_timeout": "2s", "dns_lookup_family": "V4_ONLY",
        "load_assignment": {"cluster_name": SPANS, "endpoints": [{"lb_endpoints": [{"endpoint": {"address":
            {"socket_address": {"address": t.host, "port_value": t.port}}}}]}]},
        "typed_extension_protocol_options": {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
            "@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
            "explicit_http_config": {http: {}}}},
    });
    if t.tls {
        let kind = if t.host.parse::<Ipv4Addr>().is_ok() { "IP_ADDRESS" } else { "DNS" };
        c["transport_socket"] = json!({"name": "tls", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni": t.host,
            "common_tls_context": {"validation_context": {
                "trusted_ca": {"filename": "/etc/ssl/certs/ca-certificates.crt"},
                "match_typed_subject_alt_names": [{"san_type": kind, "matcher": {"exact": t.host}}]}}}});
    }
    c
}
/// One span for each request and one for each try at a copy. The share is decided from the trace ID, so
/// every node decides alike. Between programs a caller that has decided already is followed. From
/// outside nobody can order spans that way.
pub fn traced(manager: &mut Value, t: &Tracing, node: &str, service: Option<&str>) {
    let sampler = |name: &str, more: Value| {
        let mut c = json!({"@type": format!("type.googleapis.com/envoy.extensions.tracers.opentelemetry.samplers.v3.{name}SamplerConfig")});
        for (k, v) in more.as_object().into_iter().flatten() {
            c[k] = v.clone();
        }
        let name = if name == "ParentBased" { "parent_based" } else { "trace_id_ratio_based" };
        json!({"name": format!("envoy.tracers.opentelemetry.samplers.{name}"), "typed_config": c})
    };
    let share = json!({"sampling_percentage": {"numerator": t.sample, "denominator": "MILLION"}});
    let mut by = sampler("TraceIdRatioBased", share);
    if service.is_some() {
        by = sampler("ParentBased", json!({"wrapped_sampler": by}));
    }
    let mut to = json!({
        "@type": "type.googleapis.com/envoy.config.trace.v3.OpenTelemetryConfig",
        "service_name": service.unwrap_or("edge"), "sampler": by,
    });
    if t.http {
        let scheme = if t.tls { "https" } else { "http" };
        to["http_service"] = json!({"http_uri": {"uri": format!("{scheme}://{}:{}/v1/traces", t.host, t.port),
            "cluster": SPANS, "timeout": "5s"}});
    } else {
        to["grpc_service"] =
            json!({"envoy_grpc": {"cluster_name": SPANS, "authority": t.host}, "timeout": "5s"});
    }
    let m = &mut manager["typed_config"];
    m["tracing"] = json!({
        "provider": {"name": "envoy.tracers.opentelemetry", "typed_config": to},
        "spawn_upstream_span": true,
        "custom_tags": [{"tag": "kermanich.node", "literal": {"value": node}}],
    });
    // Otherwise only a request with our own number would get a span, and programs would see that number.
    m["request_id_extension"] = json!({"typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig",
        "pack_trace_reason": false, "use_request_id_for_trace_sampling": false}});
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
pub fn listener(p: &Port, at: u16, spans: Option<(&Tracing, &str, &str)>) -> Value {
    let table = format!("r-{}", p.key());
    // Between our own programs nothing is changed on the way.
    let mut m = manager(
        &table,
        p.grpc,
        json!({
            "use_remote_address": false, "skip_xff_append": true, "generate_request_id": false,
            "server_header_transformation": "PASS_THROUGH", "stream_idle_timeout": "0s",
            "upgrade_configs": [{"upgrade_type": "websocket"}],
            "http_protocol_options": {"accept_http_10": true},
        }),
    );
    if let Some((t, node, service)) = spans {
        traced(&mut m, t, node, Some(service));
    }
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
    /// A request that may have had an effect is never sent twice.
    #[test]
    fn only_reads_are_sent_again_after_they_were_sent() {
        let r = &routes(&port(&[("v1", 1)]))[0]["routes"];
        let on = |i: usize| r[i]["route"]["retry_policy"]["retry_on"].as_str().unwrap().to_owned();
        assert_eq!(on(0), "connect-failure,refused-stream,reset-before-request,reset");
        assert_eq!(r[0]["match"]["headers"][0]["string_match"]["safe_regex"]["regex"], "GET|HEAD|OPTIONS");
        assert_eq!(on(1), "connect-failure,refused-stream,reset-before-request");
        assert!(r[1]["match"].get("headers").is_none() && r.get(2).is_none());
    }
    #[test]
    fn spans_go_nowhere_unless_somebody_says_where() {
        let p = port(&[("v1", 1)]);
        let manager = |l: &Value| l["filter_chains"][0]["filters"][0]["typed_config"].clone();
        let off = manager(&listener(&p, 10_001, None));
        assert!(off.get("tracing").is_none() && off.get("request_id_extension").is_none());
        let t = Tracing::at("http://10.0.0.5:4317", false, 100_000).unwrap();
        let on = manager(&listener(&p, 10_001, Some((&t, "m1", "shop"))));
        let to = &on["tracing"]["provider"]["typed_config"];
        assert_eq!(to["grpc_service"]["envoy_grpc"]["cluster_name"], SPANS);
        let share = &to["sampler"]["typed_config"]["wrapped_sampler"]["typed_config"]["sampling_percentage"];
        assert_eq!(
            (share["numerator"].as_u64(), share["denominator"].as_str()),
            (Some(100_000), Some("MILLION"))
        );
        // From outside nobody decides for us what is kept.
        let mut edge = manager(&listener(&p, 1, None));
        edge = json!({"typed_config": edge});
        traced(&mut edge, &t, "m1", None);
        let by = &edge["typed_config"]["tracing"]["provider"]["typed_config"]["sampler"]["name"];
        assert_eq!(by, "envoy.tracers.opentelemetry.samplers.trace_id_ratio_based");
        for wrong in ["10.0.0.5:4317", "http://", "http://a/b", "http://a:0", "http://a b", "http://a:1:2"] {
            assert!(Tracing::at(wrong, false, 1).is_err(), "{wrong}");
        }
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
