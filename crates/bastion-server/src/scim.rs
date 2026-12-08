//! RFC 7643 / RFC 7644 SCIM 2.0 Provisioning API for Microsoft Entra ID and Authentik.
//! Supports real-time User/Group sync, security clearance/compartment extensions,
//! and millisecond session revocation upon user deactivation or deletion.

use crate::ServerState;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use bastion_storage::{AuditEvent, DirectoryGroup, DirectoryUser, StorageError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tracing::info;

pub const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
pub const SCHEMA_BASTION_EXT: &str = "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User";

#[derive(Debug, Deserialize)]
pub struct ScimFilterQuery {
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimBastionExt {
    #[serde(default)]
    pub clearance: i64,
    #[serde(default)]
    pub compartments: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserInput {
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    #[serde(default = "default_active")]
    pub active: bool,
    #[serde(rename = "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User")]
    pub bastion_ext: Option<ScimBastionExt>,
}

fn default_active() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ScimMemberRef {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupInput {
    pub external_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimMemberRef>,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchRequest {
    #[serde(rename = "Operations", alias = "operations")]
    pub operations: Vec<ScimPatchOp>,
}

#[derive(Debug, Deserialize)]
pub struct ScimPatchOp {
    pub op: String,
    pub path: Option<String>,
    pub value: Option<Value>,
}

fn scim_error(status: StatusCode, detail: impl Into<String>) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "schemas": [SCHEMA_ERROR],
            "status": status.as_u16().to_string(),
            "detail": detail.into()
        })),
    )
}

fn map_storage_err(err: StorageError) -> (StatusCode, Json<Value>) {
    match err {
        StorageError::NotFound(m) => scim_error(StatusCode::NOT_FOUND, m),
        StorageError::AlreadyExists(m) => scim_error(StatusCode::CONFLICT, m),
        other => scim_error(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

fn user_to_scim(u: &DirectoryUser) -> Value {
    json!({
        "schemas": [SCHEMA_USER, SCHEMA_BASTION_EXT],
        "id": u.id,
        "externalId": u.external_id,
        "userName": u.user_name,
        "displayName": u.display_name,
        "active": u.active,
        "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User": {
            "clearance": u.clearance,
            "compartments": u.compartments
        },
        "meta": {
            "resourceType": "User",
            "created": u.created_at,
            "lastModified": u.updated_at
        }
    })
}

fn group_to_scim(g: &DirectoryGroup) -> Value {
    let members: Vec<Value> = g
        .member_ids
        .iter()
        .map(|uid| json!({ "value": uid }))
        .collect();
    json!({
        "schemas": [SCHEMA_GROUP],
        "id": g.id,
        "externalId": g.external_id,
        "displayName": g.display_name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "created": g.created_at,
            "lastModified": g.updated_at
        }
    })
}

/// Parses simple RFC 7644 equality filters like `userName eq "alice@defense.no"`.
fn parse_eq_filter(filter: Option<&str>, attr_name: &str) -> Option<String> {
    let raw = filter?.trim();
    let lower = raw.to_ascii_lowercase();
    let prefix = format!("{} eq ", attr_name.to_ascii_lowercase());
    if !lower.starts_with(&prefix) {
        return None;
    }
    let val = raw[prefix.len()..].trim();
    Some(val.trim_matches('"').trim_matches('\'').to_string())
}

/// Extracts `<user_id>` from Entra-style path `members[value eq "<user_id>"]`.
fn extract_member_filter_id(path: &str) -> Option<String> {
    let start = path.find('[')?;
    let end = path.rfind(']')?;
    let inner = &path[start + 1..end];
    parse_eq_filter(Some(inner), "value")
}

fn extract_member_ids(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| {
                item.get("value")
                    .and_then(|v| v.as_str())
                    .or_else(|| item.as_str())
                    .map(String::from)
            })
            .collect(),
        Some(Value::Object(obj)) => obj
            .get("value")
            .and_then(|v| v.as_str())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn audit_scim(state: &ServerState, action: &str, path: &str) {
    state
        .metrics
        .scim_operations
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _ = state.audit.append(&AuditEvent {
        timestamp: Utc::now(),
        subject: "scim-provisioner".into(),
        session_id: "scim".into(),
        device_id: "idp".into(),
        share: "_scim".into(),
        path: path.to_string(),
        action: action.to_string(),
        allowed: true,
    });
}

/// Builds the `/scim/v2/*` router mounted into the server's HTTP API.
pub fn scim_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(service_provider_config),
        )
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .with_state(state)
}

async fn service_provider_config(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    Ok(Json(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": 500 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token authentication for SCIM 2.0"
            }
        ]
    })))
}

async fn list_users(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(q): Query<ScimFilterQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let uname = parse_eq_filter(q.filter.as_deref(), "userName");
    let users = state
        .directory
        .list_users(uname.as_deref())
        .map_err(map_storage_err)?;
    let resources: Vec<Value> = users.iter().map(user_to_scim).collect();
    Ok(Json(json!({
        "schemas": [SCHEMA_LIST],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })))
}

async fn create_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(input): Json<ScimUserInput>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let (clearance, compartments) = match input.bastion_ext {
        Some(ext) => (ext.clearance, ext.compartments),
        None => (0, Vec::new()),
    };
    let user = state
        .directory
        .create_user(
            input.external_id,
            input.user_name,
            input.display_name,
            input.active,
            clearance,
            compartments,
        )
        .map_err(map_storage_err)?;
    audit_scim(
        &state,
        "scim_create_user",
        &format!("/Users/{}", user.user_name),
    );
    info!(user = %user.user_name, active = user.active, "SCIM provisioned user");
    Ok((StatusCode::CREATED, Json(user_to_scim(&user))))
}

async fn get_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let user = state.directory.get_user(&id).map_err(map_storage_err)?;
    Ok(Json(user_to_scim(&user)))
}

async fn replace_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ScimUserInput>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let mut user = state.directory.get_user(&id).map_err(map_storage_err)?;
    user.external_id = input.external_id;
    user.user_name = input.user_name;
    user.display_name = input.display_name;
    user.active = input.active;
    if let Some(ext) = input.bastion_ext {
        user.clearance = ext.clearance;
        user.compartments = ext.compartments;
    }
    let updated = state
        .directory
        .update_user(&user)
        .map_err(map_storage_err)?;
    if !updated.active {
        let revoked = state.sessions.revoke_user(&updated.user_name);
        info!(user = %updated.user_name, revoked, "SCIM deactivated user; revoked active sessions");
    }
    audit_scim(
        &state,
        "scim_replace_user",
        &format!("/Users/{}", updated.user_name),
    );
    Ok(Json(user_to_scim(&updated)))
}

async fn patch_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<ScimPatchRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let mut user = state.directory.get_user(&id).map_err(map_storage_err)?;

    for op in patch.operations {
        let op_lower = op.op.to_ascii_lowercase();
        let path_lower = op.path.as_deref().unwrap_or("").to_ascii_lowercase();

        if op_lower == "replace" || op_lower == "add" {
            match path_lower.as_str() {
                "active" => {
                    if let Some(b) = op.value.as_ref().and_then(|v| v.as_bool()) {
                        user.active = b;
                    }
                }
                "username" => {
                    if let Some(s) = op.value.as_ref().and_then(|v| v.as_str()) {
                        user.user_name = s.to_string();
                    }
                }
                "displayname" => {
                    user.display_name =
                        op.value.as_ref().and_then(|v| v.as_str()).map(String::from);
                }
                p if p.ends_with(":clearance") || p == "clearance" => {
                    if let Some(c) = op.value.as_ref().and_then(|v| v.as_i64()) {
                        user.clearance = c;
                    }
                }
                p if p.ends_with(":compartments") || p == "compartments" => {
                    if let Some(arr) = op.value.as_ref().and_then(|v| v.as_array()) {
                        user.compartments = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect();
                    }
                }
                "" => {
                    // Entra ID often sends pathless replace with an object value: {"active": false}
                    if let Some(obj) = op.value.as_ref().and_then(|v| v.as_object()) {
                        if let Some(b) = obj.get("active").and_then(|v| v.as_bool()) {
                            user.active = b;
                        }
                        if let Some(s) = obj.get("userName").and_then(|v| v.as_str()) {
                            user.user_name = s.to_string();
                        }
                        if let Some(s) = obj.get("displayName").and_then(|v| v.as_str()) {
                            user.display_name = Some(s.to_string());
                        }
                        if let Some(ext) = obj.get(SCHEMA_BASTION_EXT).and_then(|v| v.as_object()) {
                            if let Some(c) = ext.get("clearance").and_then(|v| v.as_i64()) {
                                user.clearance = c;
                            }
                            if let Some(arr) = ext.get("compartments").and_then(|v| v.as_array()) {
                                user.compartments = arr
                                    .iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect();
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let updated = state
        .directory
        .update_user(&user)
        .map_err(map_storage_err)?;
    if !updated.active {
        let revoked = state.sessions.revoke_user(&updated.user_name);
        info!(user = %updated.user_name, revoked, "SCIM PATCH deactivated user; revoked active sessions");
    }
    audit_scim(
        &state,
        "scim_patch_user",
        &format!("/Users/{}", updated.user_name),
    );
    Ok(Json(user_to_scim(&updated)))
}

async fn delete_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let deleted = state.directory.delete_user(&id).map_err(map_storage_err)?;
    let revoked = state.sessions.revoke_user(&deleted.user_name);
    info!(user = %deleted.user_name, revoked, "SCIM deleted user; revoked active sessions");
    audit_scim(
        &state,
        "scim_delete_user",
        &format!("/Users/{}", deleted.user_name),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn list_groups(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(q): Query<ScimFilterQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let name = parse_eq_filter(q.filter.as_deref(), "displayName");
    let groups = state
        .directory
        .list_groups(name.as_deref())
        .map_err(map_storage_err)?;
    let resources: Vec<Value> = groups.iter().map(group_to_scim).collect();
    Ok(Json(json!({
        "schemas": [SCHEMA_LIST],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })))
}

async fn create_group(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(input): Json<ScimGroupInput>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let member_ids: Vec<String> = input.members.into_iter().map(|m| m.value).collect();
    let group = state
        .directory
        .create_group(input.external_id, input.display_name, member_ids)
        .map_err(map_storage_err)?;
    audit_scim(
        &state,
        "scim_create_group",
        &format!("/Groups/{}", group.display_name),
    );
    Ok((StatusCode::CREATED, Json(group_to_scim(&group))))
}

async fn get_group(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let group = state.directory.get_group(&id).map_err(map_storage_err)?;
    Ok(Json(group_to_scim(&group)))
}

async fn replace_group(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ScimGroupInput>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let member_ids: Vec<String> = input.members.into_iter().map(|m| m.value).collect();
    let group = state
        .directory
        .replace_group(&id, input.external_id, input.display_name, member_ids)
        .map_err(map_storage_err)?;
    audit_scim(
        &state,
        "scim_replace_group",
        &format!("/Groups/{}", group.display_name),
    );
    Ok(Json(group_to_scim(&group)))
}

async fn patch_group(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(patch): Json<ScimPatchRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    let mut group = state.directory.get_group(&id).map_err(map_storage_err)?;

    for op in patch.operations {
        let op_lower = op.op.to_ascii_lowercase();
        let path_raw = op.path.as_deref().unwrap_or("");
        let path_lower = path_raw.to_ascii_lowercase();

        match op_lower.as_str() {
            "add" if path_lower == "members" => {
                let ids = extract_member_ids(op.value.as_ref());
                group = state
                    .directory
                    .add_group_members(&id, &ids)
                    .map_err(map_storage_err)?;
            }
            "remove" if path_lower.starts_with("members") => {
                let mut ids = extract_member_ids(op.value.as_ref());
                if ids.is_empty()
                    && let Some(filtered_id) = extract_member_filter_id(path_raw)
                {
                    ids.push(filtered_id);
                }
                group = state
                    .directory
                    .remove_group_members(&id, &ids)
                    .map_err(map_storage_err)?;
            }
            "replace" if path_lower == "members" => {
                let ids = extract_member_ids(op.value.as_ref());
                group = state
                    .directory
                    .replace_group(
                        &id,
                        group.external_id.clone(),
                        group.display_name.clone(),
                        ids,
                    )
                    .map_err(map_storage_err)?;
            }
            "replace" if path_lower == "displayname" => {
                if let Some(new_name) = op.value.as_ref().and_then(|v| v.as_str()) {
                    group = state
                        .directory
                        .replace_group(
                            &id,
                            group.external_id.clone(),
                            new_name.to_string(),
                            group.member_ids.clone(),
                        )
                        .map_err(map_storage_err)?;
                }
            }
            _ => {}
        }
    }

    audit_scim(
        &state,
        "scim_patch_group",
        &format!("/Groups/{}", group.display_name),
    );
    Ok(Json(group_to_scim(&group)))
}

async fn delete_group(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    state
        .verify_scim_bearer(&headers)
        .map_err(|(s, m)| scim_error(s, m))?;
    state.directory.delete_group(&id).map_err(map_storage_err)?;
    audit_scim(&state, "scim_delete_group", &format!("/Groups/{id}"));
    Ok(StatusCode::NO_CONTENT)
}
