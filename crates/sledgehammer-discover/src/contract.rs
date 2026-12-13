//! Compare reviewed native contracts with proposed uses. Agreement is only
//! consistency between records. The caller verifies evidence and identity.

use crate::bindings::{AbiType, FnSig, MAX_PARAMS};
use serde::{Deserialize, Serialize};

/// A receiver occupies the first native parameter when present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Receiver {
    /// Free or static function.
    None,
    /// Pointer to an instance of the named owner.
    Instance(String),
}

/// Supported ways to deliver one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReturnTransport {
    /// Ordinary return, including void.
    Direct(AbiType),
    /// Void function writing through an explicit pointer.
    Output {
        /// Zero-based native parameter position including any receiver.
        index: usize,
        /// Type written to the destination.
        value: AbiType,
    },
}

/// How long referenced storage must remain valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    /// No borrowed storage.
    Owned,
    /// Through return.
    Call,
    /// Through the current frame.
    Frame,
    /// Through process exit.
    Static,
}

/// Required calling thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Thread {
    /// Verified thread independent.
    Any,
    /// Main thread.
    Main,
    /// Render thread.
    Render,
}

/// Required execution phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Verified phase independent.
    Any,
    /// Update phase.
    Update,
    /// Render phase.
    Render,
}

/// Failure signaling convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPath {
    /// No failure path.
    Infallible,
    /// Null pointer on failure.
    Null,
    /// False on failure.
    False,
}

/// Effects on application state, excluding the output destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateEffect {
    /// No mutation.
    ReadOnly,
    /// May mutate application state.
    Write,
}

/// Omitted dimensions remain unknown even if omitted on both sides.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    /// Receiver and owner.
    pub receiver: Option<Receiver>,
    /// Ordered native slots including receiver and output pointers.
    pub parameters: Option<Vec<AbiType>>,
    /// How the caller receives the value.
    pub return_transport: Option<ReturnTransport>,
    /// Storage validity requirement.
    pub lifetime: Option<Lifetime>,
    /// Thread affinity.
    pub thread: Option<Thread>,
    /// Timing requirement.
    pub phase: Option<Phase>,
    /// How to detect failure.
    pub error_path: Option<ErrorPath>,
    /// Whether the call may mutate application state.
    pub state_effect: Option<StateEffect>,
}

/// One independently compared property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    /// Receiver presence or owner.
    Receiver,
    /// Native slot types and order.
    Parameters,
    /// Result destination or type.
    ReturnTransport,
    /// Storage validity.
    Lifetime,
    /// Thread affinity.
    Thread,
    /// Execution phase.
    Phase,
    /// Failure signaling.
    ErrorPath,
    /// Mutation.
    StateEffect,
}

/// A reason to withhold the proposed use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Property that failed comparison.
    pub dimension: Dimension,
    /// False for missing evidence, true for incompatible declarations.
    pub proven: bool,
}

impl Contract {
    fn inconsistent(&self, dimension: Dimension) -> bool {
        let params = self.parameters.as_deref();
        match dimension {
            Dimension::Receiver => matches!(&self.receiver, Some(Receiver::Instance(owner))
                if owner.trim().is_empty() || params.is_some_and(|p| p.first() != Some(&AbiType::Ptr))),
            Dimension::Parameters => {
                params.is_some_and(|p| p.len() > MAX_PARAMS || p.contains(&AbiType::Void))
            }
            Dimension::ReturnTransport => {
                matches!(self.return_transport, Some(ReturnTransport::Output { index, value })
                if value == AbiType::Void || index >= MAX_PARAMS
                || params.is_some_and(|p| p.get(index) != Some(&AbiType::Ptr))
                || (index == 0 && matches!(self.receiver, Some(Receiver::Instance(_)))))
            }
            Dimension::ErrorPath => match (self.error_path, self.return_transport) {
                (Some(ErrorPath::False), Some(t)) => t != ReturnTransport::Direct(AbiType::Bool),
                (Some(ErrorPath::Null), Some(t)) => {
                    !matches!(t, ReturnTransport::Direct(AbiType::Ptr | AbiType::Cstr))
                }
                _ => false,
            },
            _ => false,
        }
    }
}

/// Compare in stable dimension order. Identical but internally impossible
/// declarations also fail. Empty findings do not independently authorize use.
#[must_use]
pub fn compare(reviewed: &Contract, proposed: &Contract) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut check = |dimension, known: bool, equal: bool| {
        let invalid = reviewed.inconsistent(dimension) || proposed.inconsistent(dimension);
        if invalid || !known || !equal {
            findings.push(Finding {
                dimension,
                proven: known || invalid,
            });
        }
    };
    macro_rules! compare_field {
        ($dimension:ident, $field:ident) => {
            check(
                Dimension::$dimension,
                reviewed.$field.is_some() && proposed.$field.is_some(),
                reviewed.$field == proposed.$field,
            )
        };
    }
    compare_field!(Receiver, receiver);
    compare_field!(Parameters, parameters);
    compare_field!(ReturnTransport, return_transport);
    compare_field!(Lifetime, lifetime);
    compare_field!(Thread, thread);
    compare_field!(Phase, phase);
    compare_field!(ErrorPath, error_path);
    compare_field!(StateEffect, state_effect);
    findings
}

impl Contract {
    /// Native ABI for comparison only. This does not check lifetime, effects,
    /// timing or error handling. Output slots are already in the parameter list.
    #[must_use]
    pub fn signature(&self) -> Option<FnSig> {
        self.receiver.as_ref()?;
        let params = self.parameters.as_ref()?;
        let ret = match self.return_transport? {
            ReturnTransport::Direct(value) => value,
            ReturnTransport::Output { .. } => AbiType::Void,
        };
        if [
            Dimension::Receiver,
            Dimension::Parameters,
            Dimension::ReturnTransport,
        ]
        .into_iter()
        .any(|dimension| self.inconsistent(dimension))
        {
            return None;
        }
        Some(FnSig {
            params: params.clone(),
            ret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapper() -> Contract {
        serde_json::from_str(
            r#"{
            "receiver":{"instance":"Player"},
            "parameters":["ptr","ptr"],
            "return_transport":{"output":{"index":1,"value":"f32"}},
            "lifetime":"call","thread":"main","phase":"update",
            "error_path":"infallible","state_effect":"read_only"
        }"#,
        )
        .unwrap()
    }

    #[test]
    fn output_pointer_is_not_a_direct_return() {
        let reviewed = wrapper();
        assert!(compare(&reviewed, &reviewed).is_empty());
        assert_eq!(
            reviewed.signature(),
            Some(FnSig {
                params: vec![AbiType::Ptr; 2],
                ret: AbiType::Void
            })
        );
        let proposed = Contract {
            parameters: Some(vec![AbiType::Ptr]),
            return_transport: Some(ReturnTransport::Direct(AbiType::F32)),
            ..reviewed.clone()
        };
        assert_eq!(
            compare(&reviewed, &proposed),
            [
                Finding {
                    dimension: Dimension::Parameters,
                    proven: true
                },
                Finding {
                    dimension: Dimension::ReturnTransport,
                    proven: true
                },
            ]
        );
    }

    #[test]
    fn missing_is_not_agreement_or_contradiction() {
        let unknown: Contract = serde_json::from_str("{}").unwrap();
        assert!(unknown.signature().is_none());
        for other in [wrapper(), Contract::default()] {
            let findings = compare(&unknown, &other);
            assert_eq!(findings.len(), 8);
            assert!(findings.iter().all(|f| !f.proven));
            assert_eq!(findings, compare(&other, &unknown));
        }
    }

    #[test]
    fn equal_abi_does_not_clear_behavioral_conflicts() {
        let mut reviewed = wrapper();
        reviewed.return_transport = Some(ReturnTransport::Direct(AbiType::Bool));
        let proposed = Contract {
            receiver: Some(Receiver::Instance("World".into())),
            lifetime: Some(Lifetime::Frame),
            thread: Some(Thread::Render),
            phase: Some(Phase::Render),
            error_path: Some(ErrorPath::False),
            state_effect: Some(StateEffect::Write),
            ..reviewed.clone()
        };
        assert_eq!(reviewed.signature(), proposed.signature());
        let findings = compare(&reviewed, &proposed);
        assert!(findings.iter().all(|f| f.proven));
        assert_eq!(
            findings.iter().map(|f| f.dimension).collect::<Vec<_>>(),
            [
                Dimension::Receiver,
                Dimension::Lifetime,
                Dimension::Thread,
                Dimension::Phase,
                Dimension::ErrorPath,
                Dimension::StateEffect,
            ]
        );
    }

    #[test]
    fn matching_invalid_shapes_still_fail() {
        for params in [
            vec![],
            vec![AbiType::F32, AbiType::Ptr],
            vec![AbiType::Ptr, AbiType::F32],
            vec![AbiType::Ptr; MAX_PARAMS + 1],
        ] {
            let invalid = Contract {
                parameters: Some(params),
                ..wrapper()
            };
            assert!(invalid.signature().is_none());
            assert!(compare(&invalid, &invalid).iter().any(|f| f.proven));
        }
        let overlap = Contract {
            return_transport: Some(ReturnTransport::Output {
                index: 0,
                value: AbiType::F32,
            }),
            ..wrapper()
        };
        assert!(overlap.signature().is_none());
        assert_eq!(
            compare(&overlap, &overlap),
            [Finding {
                dimension: Dimension::ReturnTransport,
                proven: true
            }]
        );
    }
}
