//! FEAT-08a preparation, verification and operation listing records.

use serde::{Deserialize, Deserializer, Serialize, de};
use std::{fmt, marker::PhantomData};

use crate::{
    MaintenanceOperationSnapshot, ObservationReason, OperationId, OperationSnapshot,
    OperationState, TimestampMs,
};

macro_rules! object_wire {
    ($record:ty, $wire:ty $(, $validate:ident)?) => {
        impl WireFields for $record {
            fn deserialize_fields<'de, D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                <$wire>::deserialize(d)
            }
        }

        impl<'de> Deserialize<'de> for $record {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let record: Self = deserialize_object(d)?;
                $(record.$validate().map_err(de::Error::custom)?;)?
                Ok(record)
            }
        }

        impl Serialize for $record {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $(self.$validate().map_err(serde::ser::Error::custom)?;)?
                <$wire>::serialize(self, serializer)
            }
        }
    };
}

// Each field list generates the public DTO and a private derived codec.
// Only the map-checked traits are callable through the public DTO.
macro_rules! wire_struct {
    (
        $(#[$record_attribute:meta])*
        pub struct $record:ident as $wire:ident($remote:literal $(, $mode:meta)?)
        $(=> $validate:ident)?
        {
            $(
                $(#[doc = $doc:literal])*
                $(#[serde($($field_attribute:tt)*)])*
                pub $field:ident: $field_type:ty,
            )*
        }
    ) => {
        $(#[$record_attribute])*
        pub struct $record {
            $($(#[doc = $doc])* pub $field: $field_type,)*
        }

        #[derive(Serialize, Deserialize)]
        #[serde(remote = $remote $(, $mode)?)]
        struct $wire {
            $($(#[serde($($field_attribute)*)])* $field: $field_type,)*
        }

        object_wire!($record, $wire $(, $validate)?);
    };
}

pub const ACQUISITION_AUTH_HEADER: &str = "Dissect3D-Acquisition-Auth";
pub const PREPARATION_CONTRACT_VERSION: &str = "prep-1.0";
const MAX_PROGRESS_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreparationOperationKind {
    #[serde(rename = "models.prepare")]
    ModelsPrepare,
    #[serde(rename = "models.verify")]
    ModelsVerify,
    #[serde(rename = "runtimes.prepare")]
    RuntimesPrepare,
    #[serde(rename = "runtimes.verify")]
    RuntimesVerify,
}

impl PreparationOperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModelsPrepare => "models.prepare",
            Self::ModelsVerify => "models.verify",
            Self::RuntimesPrepare => "runtimes.prepare",
            Self::RuntimesVerify => "runtimes.verify",
        }
    }

    pub(crate) fn is_prepare(self) -> bool {
        matches!(self, Self::ModelsPrepare | Self::RuntimesPrepare)
    }

    pub(crate) fn matches_target(self, target: &PreparationTarget) -> bool {
        match self {
            Self::ModelsPrepare | Self::ModelsVerify => {
                matches!(target, PreparationTarget::Model { .. })
            }
            Self::RuntimesPrepare | Self::RuntimesVerify => {
                matches!(target, PreparationTarget::Runtime { .. })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparationTarget {
    Model {
        selector: String,
        runtime_selector: Option<String>,
        variant: Option<String>,
    },
    Runtime {
        selector: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(
    remote = "PreparationTarget",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum TargetWire {
    Model {
        selector: String,
        #[serde(
            default,
            deserialize_with = "optional_value",
            skip_serializing_if = "Option::is_none"
        )]
        runtime_selector: Option<String>,
        #[serde(
            default,
            deserialize_with = "optional_value",
            skip_serializing_if = "Option::is_none"
        )]
        variant: Option<String>,
    },
    Runtime {
        selector: String,
    },
}

object_wire!(PreparationTarget, TargetWire);

wire_struct! {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct PreparationOptions as OptionsWire("PreparationOptions", deny_unknown_fields) {
        #[serde(
            default,
            deserialize_with = "optional_value",
            skip_serializing_if = "Option::is_none"
        )]
        pub evaluation_consent: Option<bool>,
    }
}

wire_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PreparationOperationRequest as RequestWire("PreparationOperationRequest", deny_unknown_fields) => validate_shape {
        pub api_version: String,
        pub kind: PreparationOperationKind,
        pub target: PreparationTarget,
        pub options: PreparationOptions,
        pub required_features: Vec<String>,
    }
}

impl PreparationOperationRequest {
    fn validate_shape(&self) -> Result<(), &'static str> {
        if !self.kind.matches_target(&self.target) {
            return Err("preparation kind and target differ");
        }
        Ok(())
    }
}

wire_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PreparationOperationReceipt as ReceiptWire("PreparationOperationReceipt") {
        pub api_version: String,
        pub accepted: bool,
        pub operation_id: OperationId,
        pub target: PreparationTarget,
        pub state: OperationState,
        pub replayed: bool,
    }
}

wire_struct! {
    #[derive(Clone, Debug)]
    pub struct PreparationOperationSnapshot as SnapshotWire("PreparationOperationSnapshot") => validate_shape {
        pub api_version: String,
        pub operation_id: OperationId,
        pub kind: PreparationOperationKind,
        pub target: PreparationTarget,
        pub state: OperationState,
        pub phase: PreparationOperationPhase,
        pub created_at_ms: TimestampMs,
        pub updated_at_ms: TimestampMs,
        /// Safe error code from the engine.
        pub error: Option<String>,
        pub findings: Vec<ObservationReason>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub active_realization_id: Option<String>,
        /// Compact JSON is bounded by CT-OPERATIONS §3.
        #[serde(
            serialize_with = "serialize_progress",
            deserialize_with = "deserialize_progress"
        )]
        pub progress: Option<serde_json::Value>,
    }
}

impl PreparationOperationSnapshot {
    fn validate_shape(&self) -> Result<(), &'static str> {
        if !self.kind.matches_target(&self.target) {
            return Err("preparation kind and target differ");
        }
        use PreparationOperationPhase as Phase;
        let allowed = match self.phase {
            Phase::Accepted | Phase::Verifying | Phase::Failed | Phase::Interrupted => true,
            Phase::Verified => !self.kind.is_prepare(),
            _ => self.kind.is_prepare(),
        };
        if !allowed {
            return Err("phase does not belong to this preparation operation kind");
        }
        Ok(())
    }
}

/// Phases shared by the four preparation and verification operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparationOperationPhase {
    Accepted,
    Resolving,
    Staging,
    Verifying,
    Activating,
    Activated,
    AlreadyPrepared,
    Verified,
    Failed,
    Interrupted,
}

/// The shared list route can filter any supported operation kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperationListQuery {
    pub kind: Option<String>,
    pub state: Option<OperationState>,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum OperationListItem {
    Preparation(PreparationOperationSnapshot),
    Shutdown(OperationSnapshot),
    Unload(MaintenanceOperationSnapshot),
}

impl<'de> Deserialize<'de> for OperationListItem {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = serde_json::Value::deserialize(d)?;
        // A malformed preparation item must not fall through to a legacy DTO
        // that ignores the preparation fields.
        match wire.get("kind").and_then(serde_json::Value::as_str) {
            Some("engine.shutdown") => serde_json::from_value(wire).map(Self::Shutdown),
            Some(crate::MODELS_UNLOAD_KIND) => serde_json::from_value(wire).map(Self::Unload),
            _ => serde_json::from_value(wire).map(Self::Preparation),
        }
        .map_err(|_| de::Error::custom("invalid operation list item"))
    }
}

wire_struct! {
    #[derive(Clone, Debug)]
    pub struct OperationPage as PageWire("OperationPage") {
        pub items: Vec<OperationListItem>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub next_cursor: Option<String>,
    }
}

wire_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PreparationCapability as CapabilityWire("PreparationCapability") {
        pub contract_version: String,
        /// Strings keep capability discovery readable when a newer engine adds kinds.
        pub supported_kinds: Vec<String>,
        pub supported_provisioners: Vec<String>,
        pub offline_isolation_status: OfflineIsolationStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub offline_policy_revision: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub offline_coverage_revision: Option<String>,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineIsolationStatus {
    Ready,
    SetupRequired,
    Unsupported,
}

wire_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AuthorizeScopesRequest as ScopesRequestWire("AuthorizeScopesRequest", deny_unknown_fields) {
        pub scopes: Vec<String>,
    }
}

wire_struct! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AuthorizeScopesReceipt as ScopesReceiptWire("AuthorizeScopesReceipt") {
        pub authorization_id: String,
        pub scopes: Vec<String>,
        pub granted_operations: Vec<String>,
    }
}

fn check_progress_size(progress: Option<&serde_json::Value>) -> Result<(), &'static str> {
    if let Some(progress) = progress {
        let encoded = serde_json::to_vec(progress).map_err(|_| "invalid preparation progress")?;
        if encoded.len() > MAX_PROGRESS_BYTES {
            return Err("preparation progress exceeds its byte limit");
        }
    }
    Ok(())
}

fn serialize_progress<S: serde::Serializer>(
    progress: &Option<serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    check_progress_size(progress.as_ref()).map_err(serde::ser::Error::custom)?;
    progress.serialize(serializer)
}

fn deserialize_progress<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    let progress = Option::<serde_json::Value>::deserialize(deserializer)?;
    check_progress_size(progress.as_ref()).map_err(de::Error::custom)?;
    Ok(progress)
}

fn optional_value<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Serde's regular struct and internally tagged enum decoders accept
// positional arrays. Keep the field definitions derived, but drive those
// decoders only from a map at these wire boundaries.
trait WireFields: Sized {
    fn deserialize_fields<'de, D: Deserializer<'de>>(d: D) -> Result<Self, D::Error>;
}

fn deserialize_object<'de, D: Deserializer<'de>, T: WireFields>(d: D) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: WireFields> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize_fields(de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(ObjectVisitor(PhantomData))
}

#[cfg(test)]
#[path = "preparation_tests.rs"]
mod tests;
