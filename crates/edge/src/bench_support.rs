//! Test-only-in-practice fixtures exposed behind the `bench-support` feature.
//! They keep private request-path types out of the crate's normal public API.

use std::{
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header};
use impulse_config::{
    backend_endpoint::BackendEndpoint,
    config::{AccessLog, ForwardedHeaderPolicy, Resilience, UpstreamHostPolicy},
};
use impulse_contracts::IngressProtocol;
use impulse_http3_ingress::ActiveStreams;
use impulse_lb::{BackendInput, upstream_pool::UpstreamPool};
use impulse_plugins::{
    PluginConstructionInputs, UpstreamPluginInputs, compile_generation_plugin_plans,
    compiled_plugin_catalog,
};

pub use crate::{BenchmarkLbKeyCase, quic_listener::BenchmarkStreamProgressCase};
use crate::{
    edge_core::{
        request_completion::RequestCompletion, request_validation::validate_http_request_parts,
        routing::util::request_path_is_ambiguous,
    },
    resilience::runtime::RuntimeResilience,
    routing::index::RouteIndex,
    runtime::{
        body_buffer_pool::BodyBufferPool,
        connection::{
            request::{PendingForward, RequestEnvelope},
            stream::{
                DispatchReadyState, RequestBodyState, RequestContext, RequestMode, RoutingSnapshot,
            },
        },
        listener::connection_registry_benchmark_round_trip,
    },
};

/// Models one request body's production-sized chunk copies into queued Bytes.
pub struct RequestBodyChunkCase {
    source: Vec<u8>,
    pool: BodyBufferPool,
    chunks: Vec<Bytes>,
}

impl RequestBodyChunkCase {
    pub fn new(body_bytes: usize) -> Self {
        let read_count = body_bytes.div_ceil(crate::constants::MAX_DATAGRAM_SIZE_BYTES);
        let chunks_per_read = crate::constants::MAX_DATAGRAM_SIZE_BYTES
            .div_ceil(crate::constants::REQUEST_CHUNK_BYTES_LIMIT);
        let chunk_count = read_count.saturating_mul(chunks_per_read);
        let pool = BodyBufferPool::default();
        pool.prime_benchmark_lock();
        Self {
            source: vec![b'x'; body_bytes],
            pool,
            chunks: Vec::with_capacity(chunk_count),
        }
    }

    pub fn copy_with_pool(&mut self) -> usize {
        self.chunks.clear();
        for read in self
            .source
            .chunks(crate::constants::MAX_DATAGRAM_SIZE_BYTES)
        {
            self.chunks.extend(self.pool.copy_chunks(read));
        }
        self.chunks.len()
    }

    pub fn copy_with_pool_per_chunk(&mut self) -> usize {
        self.chunks.clear();
        for read in self
            .source
            .chunks(crate::constants::MAX_DATAGRAM_SIZE_BYTES)
        {
            for chunk in read.chunks(crate::constants::REQUEST_CHUNK_BYTES_LIMIT) {
                self.chunks.push(self.pool.copy_bytes(chunk));
            }
        }
        self.chunks.len()
    }

    pub fn copy_directly(&mut self) -> usize {
        self.chunks.clear();
        for read in self
            .source
            .chunks(crate::constants::MAX_DATAGRAM_SIZE_BYTES)
        {
            for chunk in read.chunks(crate::constants::REQUEST_CHUNK_BYTES_LIMIT) {
                self.chunks.push(Bytes::copy_from_slice(chunk));
            }
        }
        self.chunks.len()
    }

    pub fn release_chunks(&mut self) {
        self.chunks.clear();
    }
}

pub fn path_is_ambiguous(path: &str) -> bool {
    request_path_is_ambiguous(path)
}

pub struct RequestValidationCase {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    resilience: RuntimeResilience,
}

impl RequestValidationCase {
    pub fn for_target(target: &str) -> Self {
        let method = Method::GET;
        let uri = target.parse().expect("benchmark URI");
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("api.example.com"));
        Self {
            method,
            uri,
            headers,
            resilience: RuntimeResilience::from_config(&Resilience::default(), 1024),
        }
    }

    pub fn common() -> Self {
        Self::for_target("/api/items?limit=20")
    }

    pub fn canonical_escape() -> Self {
        let mut case = Self::common();
        case.uri = "/api/%69tems?limit=20".parse().expect("benchmark URI");
        case
    }

    pub fn validate(&self) -> bool {
        validate_http_request_parts(&self.method, &self.uri, &self.headers, &self.resilience)
            .is_ok()
    }

    pub fn validate_then_lookup_recanonicalizing(
        &self,
        index: &RouteIndex,
        host: Option<&str>,
    ) -> Option<crate::routing::decision::RouteDecision> {
        let validated =
            validate_http_request_parts(&self.method, &self.uri, &self.headers, &self.resilience)
                .ok()?;
        index.lookup_with_decision_for_method(&validated.path, host, Some(&validated.method))
    }

    pub fn validate_then_lookup_reusing_canonical_path(
        &self,
        index: &RouteIndex,
        host: Option<&str>,
    ) -> Option<crate::routing::decision::RouteDecision> {
        let validated =
            validate_http_request_parts(&self.method, &self.uri, &self.headers, &self.resilience)
                .ok()?;
        index.lookup_with_decision_for_canonical_path(
            validated.route_path(),
            host,
            Some(&validated.method),
        )
    }
}

pub fn connection_registry_round_trip() -> impl FnMut() -> usize {
    connection_registry_benchmark_round_trip()
}

pub struct ActiveStreamPollCase {
    streams: Vec<ActiveStreams<()>>,
    active_stream_count: Arc<AtomicUsize>,
}

impl ActiveStreamPollCase {
    pub fn new(connection_count: usize, active_stream_count: usize) -> Self {
        assert!(connection_count > 0);
        let active_count = Arc::new(AtomicUsize::new(0));
        let mut streams = (0..connection_count)
            .map(|_| ActiveStreams::with_counter(Arc::clone(&active_count)))
            .collect::<Vec<_>>();
        for stream_id in 0..active_stream_count {
            let connection_index = connection_count - 1 - stream_id % connection_count;
            streams[connection_index].insert(stream_id as u64, ());
        }

        Self {
            streams,
            active_stream_count: active_count,
        }
    }

    pub fn has_active_streams_by_scan(&self) -> bool {
        self.streams.iter().any(|streams| !streams.is_empty())
    }

    pub fn has_active_streams_by_count(&self) -> bool {
        self.active_stream_count.load(Ordering::Relaxed) != 0
    }
}

pub struct StreamIdSnapshotCase {
    streams: ActiveStreams<()>,
    scratch: Vec<u64>,
}

pub struct ResponseHeadersCase {
    headers: HeaderMap,
    alt_svc_value: Bytes,
}

impl ResponseHeadersCase {
    pub fn new(header_count: usize, listen_port: u16) -> Self {
        let mut headers = HeaderMap::with_capacity(header_count);
        for index in 0..header_count {
            let name = HeaderName::from_bytes(format!("x-bench-{index:02}").as_bytes())
                .expect("benchmark header name");
            let value = HeaderValue::from_str(&format!("value-{index:02}"))
                .expect("benchmark header value");
            headers.insert(name, value);
        }

        Self {
            headers,
            alt_svc_value: crate::runtime::connection::response::precompute_alt_svc_value(
                listen_port,
            ),
        }
    }

    pub fn allocating_headers(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut headers: Vec<(Vec<u8>, Vec<u8>)> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect();
        headers.push((b"alt-svc".to_vec(), self.alt_svc_value.to_vec()));
        headers
    }

    pub fn precomputed_alt_svc_headers(&self) -> (Vec<(Vec<u8>, Vec<u8>)>, Bytes) {
        let headers = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect();
        (headers, self.alt_svc_value.clone())
    }
}

impl StreamIdSnapshotCase {
    pub fn new(stream_count: usize) -> Self {
        let mut streams = ActiveStreams::new();
        for stream_id in 0..stream_count {
            streams.insert(stream_id as u64, ());
        }
        Self {
            streams,
            scratch: Vec::with_capacity(stream_count),
        }
    }

    pub fn allocating_snapshot(&self) -> Vec<u64> {
        self.streams.keys().copied().collect()
    }

    pub fn reused_snapshot(&mut self) -> &[u64] {
        self.streams.copy_stream_ids_into(&mut self.scratch);
        &self.scratch
    }

    /// Measures the no-I/O stream traversal used by the progress pass: snapshot
    /// IDs, then look each one up in the active stream map. Timeout, response,
    /// and upstream branches require live QUIC/runtime state and are excluded.
    pub fn allocating_progress_pass(&self) -> usize {
        let stream_ids = self.streams.keys().copied().collect::<Vec<_>>();
        stream_ids
            .iter()
            .filter(|stream_id| self.streams.get(*stream_id).is_some())
            .count()
    }

    pub fn reused_progress_pass(&mut self) -> usize {
        self.streams.copy_stream_ids_into(&mut self.scratch);
        self.scratch
            .iter()
            .filter(|stream_id| self.streams.get(*stream_id).is_some())
            .count()
    }
}

pub struct RequestEnvelopeCase {
    state: DispatchReadyState,
    upstream_pool: Arc<RwLock<UpstreamPool>>,
}

impl RequestEnvelopeCase {
    pub fn new() -> Self {
        let now = Instant::now();
        let method: Arc<str> = Arc::from("GET");
        let path: Arc<str> = Arc::from("/api/items?limit=20");
        let upstream_name: Arc<str> = Arc::from("api");
        let backend_addr: Arc<str> = Arc::from("127.0.0.1:8080");
        let request_id = 42;
        let route_id = impulse_contracts::RouteId::new(0);
        let upstream_id = impulse_contracts::UpstreamId::new(0);
        let backend_id = impulse_contracts::BackendId::new(0);
        let pending_forward = Arc::new(PendingForward {
            method: Arc::clone(&method),
            path: Arc::clone(&path),
            authority: Some(Arc::from("api.example.com")),
            headers: Arc::new(vec![quiche::h3::Header::new(b":method", b"GET")]),
            route_id,
            upstream_id,
            upstream_name: Arc::clone(&upstream_name),
            backend_id,
            backend_addr: Arc::clone(&backend_addr),
            backend_index: 0,
            transport_identity: Arc::new(
                BackendEndpoint::parse("127.0.0.1:8080").expect("benchmark endpoint"),
            ),
            lb_key: Arc::from("api.example.com"),
            client_addr: "127.0.0.1:45000".parse().expect("benchmark client"),
            request_id,
            trace_id: None,
            span_id: None,
            host_policy: UpstreamHostPolicy::default(),
            forwarded_header_policy: ForwardedHeaderPolicy::default(),
            plugin_plan: Arc::new(impulse_plugins::CompiledPluginPlan::default()),
            auth_header_mutations: None,
        });
        let routing = RoutingSnapshot {
            route_id,
            upstream_id,
            backend_id,
            backend_addr: Arc::clone(&backend_addr),
            backend_index: 0,
            upstream_name,
            route_reason:
                crate::edge_core::routing::decision::RouteDecisionReason::DefaultPathLonger,
            route_path_len: 1,
            route_host_specific: false,
            backend_lb: None,
        };
        let context = RequestContext {
            request_id,
            tracing: None,
            method: "GET".to_string().into(),
            path: "/api/items?limit=20".to_string().into(),
            authority: Some("api.example.com".to_string()),
            start: now,
            total_request_deadline: now + Duration::from_secs(30),
            completion: RequestCompletion::default(),
        };
        Self {
            state: DispatchReadyState {
                context,
                routing,
                request_mode: RequestMode::Bodyless,
                request_body: RequestBodyState::FinReceived,
                request_body_runtime: None,
                pending_forward,
            },
            upstream_pool: Arc::new(RwLock::new(UpstreamPool::new(std::iter::empty::<
                BackendInput,
            >()))),
        }
    }

    pub fn build(self) -> usize {
        let envelope = self.into_envelope();
        std::hint::black_box(envelope.method.len() + envelope.path.len())
    }

    pub(crate) fn into_envelope(mut self) -> RequestEnvelope {
        self.state.context.total_request_deadline = Instant::now() + Duration::from_secs(3_600);
        RequestEnvelope::from_dispatch_ready_state(
            self.state,
            self.upstream_pool,
            false,
            false,
            false,
            "x-route-decision".to_string(),
            AccessLog::default(),
            0,
            None,
        )
    }
}

#[cfg(feature = "response-compression")]
pub struct ResponseCompressionCase {
    plans: impulse_plugins::CompiledGenerationPluginPlans,
    metrics: crate::Metrics,
    request_headers: HeaderMap,
    response_headers: HeaderMap,
}

#[cfg(feature = "response-compression")]
impl ResponseCompressionCase {
    pub fn new() -> Self {
        let inputs = PluginConstructionInputs {
            connection_rate_limit: None,
            scoped_rate_limits: Box::default(),
            quota: None,
            upstreams: vec![UpstreamPluginInputs {
                upstream_name: "api".to_string(),
                api_key_auth: None,
                jwt_auth: None,
                external_auth: None,
                response_cache: None,
                response_compression: Some(impulse_plugins::ResponseCompressionInput {
                    minimum_size_bytes: 512,
                }),
            }]
            .into_boxed_slice(),
        };
        let plans = compile_generation_plugin_plans(compiled_plugin_catalog(), 1, inputs)
            .expect("benchmark plugin plan");
        let mut request_headers = HeaderMap::new();
        request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let mut response_headers = HeaderMap::new();
        response_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        response_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("2048"));
        Self {
            plans,
            metrics: crate::Metrics::default(),
            request_headers,
            response_headers,
        }
    }

    pub fn evaluate(&self) -> bool {
        let request = impulse_contracts::PluginRequestView {
            request_id: 1,
            generation: 1,
            worker_slot: 0,
            runtime_route_id: impulse_contracts::RouteId::new(0),
            route_id: Some("api"),
            upstream_name: "api",
            method: "GET",
            path: "/api/items",
            authority: Some("api.example.com"),
            peer_address: "127.0.0.1:45000".parse().expect("benchmark peer"),
            headers: None,
            has_body: false,
            body_replayable: true,
            ingress_protocol: IngressProtocol::Http3,
        };
        let plan = self
            .plans
            .upstream_plan(impulse_contracts::UpstreamId::new(0))
            .expect("compression plan");
        let result = crate::edge_core::response_processing::process_response(
            crate::edge_core::response_processing::ResponseProcessingInput {
                metrics: &self.metrics,
                plugin_plan: &plan,
                plugin_request: Some(request),
                status: http::StatusCode::OK,
                upstream_headers: &self.response_headers,
                body_mode: impulse_bridge::response::ResponseBodyMode::Normal,
                constraints: impulse_bridge::response::ResponseProtocolConstraints {
                    protocol: IngressProtocol::Http3,
                    preserve_upgrade: false,
                },
                request_method: "GET",
                request_headers: Some(&self.request_headers),
                #[cfg(feature = "response-cache")]
                cache_fill_enabled: false,
                #[cfg(feature = "response-cache")]
                cache_representation: None,
                #[cfg(feature = "response-cache")]
                now: std::time::SystemTime::UNIX_EPOCH,
            },
        );
        matches!(
            result.compression.action,
            impulse_observability::ResponseCompressionAction::Gzip
        )
    }
}

#[cfg(feature = "response-cache")]
pub fn canonical_accept_encoding(raw: Option<&str>) -> usize {
    impulse_policy::bench_canonical_accept_encoding(raw)
}

pub fn response_cache_key_bytes() -> usize {
    impulse_policy::bench_response_cache_key()
}
