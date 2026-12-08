use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to parse cedar policies: {0}")]
    ParseError(String),
    #[error("policy evaluation error: {0}")]
    EvalError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrincipalAttrs {
    pub subject: String,
    pub groups: Vec<String>,
    /// Numeric clearance level (0=Unclassified .. 4=TopSecret)
    pub clearance: i64,
    pub compartments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAttrs {
    pub share: String,
    pub path: String,
    pub classification: i64,
    pub compartment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalContext {
    pub device_hardware_backed: bool,
    pub session_id: String,
}

/// Cedar-backed RBAC + ABAC/MAC Policy Engine (default-deny).
pub struct PolicyEngine {
    policies: PolicySet,
    authorizer: Authorizer,
}

impl PolicyEngine {
    pub fn from_cedar_src(src: &str) -> Result<Self, PolicyError> {
        let policies =
            PolicySet::from_str(src).map_err(|e| PolicyError::ParseError(e.to_string()))?;
        Ok(Self {
            policies,
            authorizer: Authorizer::new(),
        })
    }

    pub fn is_allowed(
        &self,
        principal: &PrincipalAttrs,
        action: &str,
        resource: &ResourceAttrs,
        ctx: &EvalContext,
    ) -> Result<bool, PolicyError> {
        let principal_uid_str = format!("Bastion::User::\"{}\"", principal.subject);
        let action_uid_str = format!("Bastion::Action::\"{}\"", action);
        let resource_uid_str = format!(
            "Bastion::Resource::\"{}:{}\"",
            resource.share, resource.path
        );

        let principal_uid = EntityUid::from_str(&principal_uid_str)
            .map_err(|e| PolicyError::EvalError(e.to_string()))?;
        let action_uid = EntityUid::from_str(&action_uid_str)
            .map_err(|e| PolicyError::EvalError(e.to_string()))?;
        let resource_uid = EntityUid::from_str(&resource_uid_str)
            .map_err(|e| PolicyError::EvalError(e.to_string()))?;

        let entities_json = json!([
            {
                "uid": { "type": "Bastion::User", "id": principal.subject },
                "attrs": {
                    "groups": principal.groups,
                    "clearance": principal.clearance,
                    "compartments": principal.compartments
                },
                "parents": []
            },
            {
                "uid": { "type": "Bastion::Resource", "id": format!("{}:{}", resource.share, resource.path) },
                "attrs": {
                    "share": resource.share,
                    "path": resource.path,
                    "classification": resource.classification,
                    "compartment": resource.compartment
                },
                "parents": []
            }
        ]);

        let entities = Entities::from_json_value(entities_json, None)
            .map_err(|e| PolicyError::EvalError(e.to_string()))?;

        let context = Context::from_json_value(
            json!({
                "device_hardware_backed": ctx.device_hardware_backed,
                "session_id": ctx.session_id
            }),
            None,
        )
        .map_err(|e| PolicyError::EvalError(e.to_string()))?;

        let request = Request::new(principal_uid, action_uid, resource_uid, context, None)
            .map_err(|e| PolicyError::EvalError(e.to_string()))?;

        let response = self
            .authorizer
            .is_authorized(&request, &self.policies, &entities);
        Ok(response.decision() == Decision::Allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_POLICIES: &str = include_str!("../../../config/policies.cedar");

    #[test]
    fn enforces_clearance_compartment_and_tpm_for_defense_share() {
        let engine = PolicyEngine::from_cedar_src(SAMPLE_POLICIES).unwrap();

        let engineer = PrincipalAttrs {
            subject: "alice@example.no".into(),
            groups: vec!["project-nord".into()],
            clearance: 3, // Secret
            compartments: vec!["nord-radar".into()],
        };

        let secret_file = ResourceAttrs {
            share: "defense-nord".into(),
            path: "/specs/radar.pdf".into(),
            classification: 3,
            compartment: "nord-radar".into(),
        };

        // Allowed when using TPM 2.0 / hardware-backed key
        let hw_ctx = EvalContext {
            device_hardware_backed: true,
            session_id: "sess-1".into(),
        };
        assert!(
            engine
                .is_allowed(&engineer, "read", &secret_file, &hw_ctx)
                .unwrap()
        );

        // Denied when key is NOT hardware-backed
        let sw_ctx = EvalContext {
            device_hardware_backed: false,
            session_id: "sess-2".into(),
        };
        assert!(
            !engine
                .is_allowed(&engineer, "read", &secret_file, &sw_ctx)
                .unwrap()
        );

        // Denied if clearance is too low
        let mut low_clearance = engineer.clone();
        low_clearance.clearance = 1;
        assert!(
            !engine
                .is_allowed(&low_clearance, "read", &secret_file, &hw_ctx)
                .unwrap()
        );

        // Delete is forbidden for non-security-admins on classified files
        assert!(
            !engine
                .is_allowed(&engineer, "delete", &secret_file, &hw_ctx)
                .unwrap()
        );
    }
}
