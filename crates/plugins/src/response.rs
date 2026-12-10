use std::time::SystemTime;

use impulse_contracts::{
    PluginCacheView, PluginExecutionObservation, PluginExecutionOutcome, PluginKind, PluginPhase,
    PluginResponseView,
};

use crate::{CompiledCachePlugin, CompiledPluginPlan, CompiledResponsePlugin};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachePluginFillDecision {
    Disabled,
    Reject,
    Store {
        stored_at: SystemTime,
        fresh_until: SystemTime,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachePluginDecision {
    Continue,
    Bypass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachePluginExecution {
    Continue,
    Bypass { kind: PluginKind },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponsePluginDecision {
    Continue,
    Bypass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponsePluginExecution {
    Continue,
    Bypass { kind: PluginKind },
}

/// Executes cache lookup or fill policy using request and response metadata only.
#[must_use]
pub fn execute_cache_plugins<'request, 'response>(
    plan: &CompiledPluginPlan,
    phase: PluginPhase,
    cache: PluginCacheView<'request, 'response>,
    mut observe: impl FnMut(PluginExecutionObservation),
    mut evaluate: impl FnMut(
        &CompiledCachePlugin,
        PluginCacheView<'request, 'response>,
    ) -> CachePluginDecision,
) -> CachePluginExecution {
    let plugins = plan.cache_policy();
    if plugins.is_empty() {
        return CachePluginExecution::Continue;
    }

    for plugin in plugins {
        let decision = evaluate(plugin, cache);
        observe(PluginExecutionObservation {
            kind: plugin.kind(),
            phase,
            outcome: match decision {
                CachePluginDecision::Continue => PluginExecutionOutcome::Continue,
                CachePluginDecision::Bypass => PluginExecutionOutcome::Bypass,
            },
            scoped_rate_limit_outcome: None,
            async_duration: None,
        });
        if decision == CachePluginDecision::Bypass {
            return CachePluginExecution::Bypass {
                kind: plugin.kind(),
            };
        }
    }

    CachePluginExecution::Continue
}

/// Executes response policy using metadata only; response bodies and writes stay host-owned.
#[must_use]
pub fn execute_response_plugins<'request, 'response>(
    plan: &CompiledPluginPlan,
    response: PluginResponseView<'request, 'response>,
    mut observe: impl FnMut(PluginExecutionObservation),
    mut evaluate: impl FnMut(
        &CompiledResponsePlugin,
        PluginResponseView<'request, 'response>,
    ) -> ResponsePluginDecision,
) -> ResponsePluginExecution {
    let plugins = plan.response_policy();
    if plugins.is_empty() {
        return ResponsePluginExecution::Continue;
    }

    for plugin in plugins {
        let decision = evaluate(plugin, response);
        observe(PluginExecutionObservation {
            kind: plugin.kind(),
            phase: PluginPhase::ResponsePolicy,
            outcome: match decision {
                ResponsePluginDecision::Continue => PluginExecutionOutcome::Continue,
                ResponsePluginDecision::Bypass => PluginExecutionOutcome::Bypass,
            },
            scoped_rate_limit_outcome: None,
            async_duration: None,
        });
        if decision == ResponsePluginDecision::Bypass {
            return ResponsePluginExecution::Bypass {
                kind: plugin.kind(),
            };
        }
    }

    ResponsePluginExecution::Continue
}
