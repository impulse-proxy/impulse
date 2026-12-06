use http::HeaderMap;
use impulse_policy::{
    ResponseCompressionAction, ResponseCompressionBypassReason, ResponseCompressionEvaluation,
    ResponseCompressionInput as PolicyCompressionInput, ResponseCompressionPolicyInput,
    apply_gzip_response_headers, ensure_vary_accept_encoding,
    evaluate_response_compression_with_content_length,
};

use crate::ResponseCompressionInput;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompiledResponseCompression {
    input: ResponseCompressionInput,
}

impl CompiledResponseCompression {
    pub(crate) const fn new(input: ResponseCompressionInput) -> Self {
        Self { input }
    }

    #[must_use]
    pub const fn disabled_evaluation() -> ResponseCompressionEvaluation {
        ResponseCompressionEvaluation {
            action: ResponseCompressionAction::Bypass(ResponseCompressionBypassReason::Disabled),
            vary_accept_encoding: false,
        }
    }

    #[must_use]
    pub fn evaluate(
        &self,
        request_method: &str,
        request_headers: &HeaderMap,
        response_status: http::StatusCode,
        response_headers: &HeaderMap,
    ) -> ResponseCompressionEvaluation {
        let content_length = response_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        self.evaluate_with_content_length(
            request_method,
            request_headers,
            response_status,
            response_headers,
            content_length,
        )
    }

    #[must_use]
    pub fn evaluate_with_content_length(
        &self,
        request_method: &str,
        request_headers: &HeaderMap,
        response_status: http::StatusCode,
        response_headers: &HeaderMap,
        content_length: Option<usize>,
    ) -> ResponseCompressionEvaluation {
        evaluate_response_compression_with_content_length(
            PolicyCompressionInput {
                policy: ResponseCompressionPolicyInput {
                    enabled: true,
                    minimum_size_bytes: self.input.minimum_size_bytes,
                },
                request_method,
                request_headers,
                response_status,
                response_headers,
            },
            content_length,
        )
    }

    pub fn apply_negotiation_headers(
        &self,
        headers: &mut HeaderMap,
        evaluation: ResponseCompressionEvaluation,
    ) {
        if evaluation.vary_accept_encoding {
            ensure_vary_accept_encoding(headers);
        }
    }

    pub fn apply_selected_representation_headers(
        &self,
        headers: &mut HeaderMap,
        evaluation: ResponseCompressionEvaluation,
    ) {
        self.apply_negotiation_headers(headers, evaluation);
        if matches!(evaluation.action, ResponseCompressionAction::Gzip) {
            apply_gzip_response_headers(headers);
        }
    }
}
