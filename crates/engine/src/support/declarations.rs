//! Strict package decoding, identity construction, declaration validation and resolution.

use super::{
    Catalog, CatalogError, ControlledPackage, DiscoveryLimits, ModelRecord,
    PART_SET_OUTPUT_VALIDATOR_ID, PART_SET_OUTPUT_VALIDATOR_REVISION, RuntimeRecord, SchemaRecord,
    TaskBindingRecord, catalog_revision,
};
use super::{ObservationFacts, for_model_binding, for_runtime, observe};
use crate::domain::adapter_platform::{
    AdapterEntrypoint, PartCountRule, PartSetOutputPolicy, SegmentationFaceRefs, TaskShape,
};
use dissect3d_api::DeclarationValue as Value;
use dissect3d_api::{
    ContentDigest, ModelDetail, ModelSummary, RuntimeDetail, RuntimeSummary, SchemaAttachment,
    TaskBindingDetail, TaskKey, decode_json,
};
use serde::Deserialize;
use serde::Serialize;
type Map<K, V> = BTreeMap<K, V>;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod evidence_attachment;
pub(crate) use evidence_attachment::EvidenceAttachment;
#[cfg(test)]
mod evidence_attachment_tests;
mod preparation_validation;
mod runtime_validation;
mod schema_validation;
mod section_validation;
mod support_validation;
mod values;
pub(crate) use preparation_validation::{
    AccessPrerequisite, AssetClosure, DeclaredAccelerator, DeclaredArch, DeclaredOs,
    HybridComponentRole, PythonArchitecture, RealizationDescriptor, RealizationKind, ReleaseStage,
    VerifyProbe, validate_manifest_relative_path,
};
#[cfg(test)]
pub(crate) use preparation_validation::{AssetFileSpec, RealizationComponent};
use preparation_validation::{
    CLOSURE_KEYS, release_stage, validate_asset_closure, validate_realization,
    validate_support_closures,
};
use runtime_validation::*;
use schema_validation::*;
use section_validation::*;
use support_validation::*;
use values::*;

fn validate_license_notice_count(rights: &[Value]) -> Result<(), CatalogError> {
    let count = rights
        .iter()
        .filter_map(|right| right["access_prerequisites"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .filter(|text| text.starts_with("Accept license: "))
        .take(2)
        .count();
    if count > 1 {
        Err(CatalogError::InvalidPackage)
    } else {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn check_fixture_realization(document: &[u8]) -> Result<(), CatalogError> {
    let value = decode_json(document).map_err(|_| CatalogError::InvalidPackage)?;
    validate_realization(&value, ReleaseStage::Released).map(drop)
}

fn part_set_validator(validator: &Value) -> bool {
    validator["id"] == PART_SET_OUTPUT_VALIDATOR_ID
        && validator["revision"] == PART_SET_OUTPUT_VALIDATOR_REVISION
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Index {
    schema_version: String,
    required_features: Vec<String>,
    pub(super) documents: Vec<Document>,
    aliases: Vec<Alias>,
}

impl Index {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let index: Self = decode_json(bytes).map_err(|_| CatalogError::InvalidPackage)?;
        if index.schema_version != "1.0"
            || !index.required_features.is_empty()
            || index.documents.len() > 1024
            || index.aliases.len() > 1024
        {
            return Err(CatalogError::InvalidPackage);
        }
        Ok(index)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    kind: IndexDocumentKind,
    #[serde(rename = "ref")]
    reference: String,
    pub(super) sha256: ContentDigest,
    pub(super) byte_length: u64,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum IndexDocumentKind {
    Support,
    Runtime,
    Schema,
    EvidenceAttachment,
}

impl IndexDocumentKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Support => "support",
            Self::Runtime => "runtime",
            Self::Schema => "schema",
            Self::EvidenceAttachment => "evidence_attachment",
        }
    }
}

impl Document {
    pub(super) fn identity(&self) -> (&str, &str) {
        (self.kind.as_str(), &self.reference)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    kind: String,
    name: String,
    target: String,
}

struct RawDocument {
    digest: String,
    bytes: Vec<u8>,
    value: Value,
}

#[cfg(test)]
impl Catalog {
    /// Attach evidence to a disposable catalog already composed with a local
    /// acquisition origin. Use the same exact binding validator as intake.
    pub(crate) fn attach_controlled_evidence(&mut self, bytes: Vec<u8>) {
        self.attach_controlled_evidence_batch([bytes]);
    }

    pub(crate) fn attach_controlled_evidence_batch(
        &mut self,
        receipts: impl IntoIterator<Item = Vec<u8>>,
    ) {
        let documents = receipts
            .into_iter()
            .enumerate()
            .map(|(index, bytes)| {
                let digest = super::digest(&bytes);
                self.revision = super::digest(format!("{}:{digest}", self.revision).as_bytes());
                (
                    (
                        "evidence_attachment".into(),
                        format!("controlled@{}", index + 1),
                    ),
                    RawDocument {
                        digest,
                        value: dissect3d_api::decode_json(&bytes).unwrap(),
                        bytes,
                    },
                )
            })
            .collect();
        self.evidence_attachments =
            evidence_attachment::validate_attachments(&documents, &self.models, &self.runtimes)
                .expect("fixture evidence binds the exact managed selection");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemaUse {
    Input,
    Parameters,
    Output,
}

/// Validates the complete package set before returning a discoverable catalog.
pub(super) fn build_catalog(
    packages: Vec<ControlledPackage>,
    limits: DiscoveryLimits,
) -> Result<Catalog, CatalogError> {
    let mut aggregate_bytes = 0usize;
    let mut documents = BTreeMap::<(String, String), RawDocument>::new();
    let mut aliases = BTreeMap::<(String, String), String>::new();
    let mut document_rows = BTreeSet::<String>::new();
    let mut alias_rows = BTreeSet::<String>::new();
    let mut record_count = 0usize;

    for package in packages {
        aggregate_bytes = aggregate_bytes
            .checked_add(package.index_bytes.len())
            .ok_or(CatalogError::LimitExceeded)?;
        let index = Index::decode(&package.index_bytes)?;
        if index.documents.len() != package.document_bytes.len() {
            return Err(CatalogError::InvalidPackage);
        }
        for (entry, bytes) in index.documents.into_iter().zip(package.document_bytes) {
            let sha256 = entry.sha256.as_str();
            aggregate_bytes = aggregate_bytes
                .checked_add(bytes.len())
                .ok_or(CatalogError::LimitExceeded)?;
            if aggregate_bytes > limits.catalog_bytes_max {
                return Err(CatalogError::LimitExceeded);
            }
            if !valid_reference(&entry.reference, entry.kind == IndexDocumentKind::Schema)
                || usize::try_from(entry.byte_length).ok() != Some(bytes.len())
                || super::digest(&bytes) != sha256
            {
                return Err(CatalogError::InvalidPackage);
            }
            let value: Value = decode_json(&bytes).map_err(|_| CatalogError::InvalidPackage)?;
            if !bounded_value(&value, 0) {
                return Err(CatalogError::LimitExceeded);
            }
            let key = (entry.kind.as_str().to_owned(), entry.reference.clone());
            if let Some(existing) = documents.get(&key) {
                if entry.kind == IndexDocumentKind::EvidenceAttachment
                    || existing.digest != sha256
                    || existing.bytes != bytes
                {
                    return Err(CatalogError::ConflictingIdentity);
                }
            } else {
                document_rows.insert(format!(
                    "D\t{}\t{}\t{}\n",
                    entry.kind.as_str(),
                    entry.reference,
                    sha256
                ));
                documents.insert(
                    key,
                    RawDocument {
                        digest: sha256.to_owned(),
                        bytes,
                        value,
                    },
                );
            }
        }
        for alias in index.aliases {
            let target_kind = match alias.kind.as_str() {
                "model" => "support",
                "runtime" => "runtime",
                _ => return Err(CatalogError::InvalidPackage),
            };
            if !valid_name(&alias.name)
                || ["mdl_", "rtp_", "tsk_"]
                    .iter()
                    .any(|prefix| alias.name.starts_with(prefix))
                || !valid_reference(&alias.target, false)
            {
                return Err(CatalogError::InvalidPackage);
            }
            let key = (alias.kind.clone(), alias.name.clone());
            if aliases.insert(key, alias.target.clone()).is_some() {
                return Err(CatalogError::ConflictingIdentity);
            }
            alias_rows.insert(format!(
                "A\t{}\t{}\t{}\n",
                alias.kind, alias.name, alias.target
            ));
            if !documents.contains_key(&(target_kind.to_owned(), alias.target)) {
                // Resolution is checked again after all package inputs have been read.
            }
        }
    }
    if aggregate_bytes > limits.catalog_bytes_max {
        return Err(CatalogError::LimitExceeded);
    }

    for (kind, _) in documents.keys() {
        if matches!(kind.as_str(), "support" | "runtime" | "evidence_attachment") {
            record_count = record_count
                .checked_add(1)
                .ok_or(CatalogError::LimitExceeded)?;
        }
    }
    if record_count > limits.records_max {
        return Err(CatalogError::LimitExceeded);
    }
    for ((kind, _), target) in &aliases {
        let expected = if kind == "model" {
            "support"
        } else {
            "runtime"
        };
        if !documents.contains_key(&(expected.to_owned(), target.clone())) {
            return Err(CatalogError::InvalidPackage);
        }
    }

    let mut schemas = BTreeMap::<(String, String), SchemaRecord>::new();
    for ((kind, reference), raw) in &documents {
        if kind != "schema" {
            continue;
        }
        let (id, version) = reference
            .split_once('@')
            .ok_or(CatalogError::InvalidPackage)?;
        if !exact_keys(
            &raw.value,
            &[
                "schema_version",
                "id",
                "version",
                "required_features",
                "schema",
            ],
        ) || raw.value["schema_version"] != "1.0"
            || raw.value["id"] != id
            || raw.value["version"] != version
        {
            return Err(CatalogError::InvalidPackage);
        }
        let mut unresolved = Vec::new();
        let features =
            feature_array(&raw.value["required_features"]).ok_or(CatalogError::InvalidPackage)?;
        if !features.is_empty() {
            unresolved.push("required_features".to_owned());
        }
        let schema = &raw.value["schema"];
        if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
            return Err(CatalogError::InvalidPackage);
        }
        validate_schema_refs(schema).map_err(|_| CatalogError::InvalidPackage)?;
        validate_schema_tree(schema, schema, &mut unresolved, "schema", 0)
            .map_err(|_| CatalogError::InvalidPackage)?;
        schemas.insert(
            (id.to_owned(), version.to_owned()),
            SchemaRecord {
                sha256: raw.digest.clone(),
                document: raw.value.clone(),
                unresolved_paths: unresolved,
            },
        );
    }

    let mut runtimes = BTreeMap::new();
    for ((kind, reference), raw) in &documents {
        if kind != "runtime" {
            continue;
        }
        let record = validate_runtime(reference, raw)?;
        if runtimes.insert(reference.clone(), record).is_some() {
            return Err(CatalogError::ConflictingIdentity);
        }
    }

    let mut models = BTreeMap::new();
    let mut tasks = BTreeMap::new();
    for ((kind, reference), raw) in &documents {
        if kind != "support" {
            continue;
        }
        let model = validate_support(reference, raw, &schemas, &runtimes)?;
        for task in &model.tasks {
            record_count = record_count
                .checked_add(1)
                .ok_or(CatalogError::LimitExceeded)?;
            if tasks.insert(task.id.clone(), task.clone()).is_some() {
                return Err(CatalogError::ConflictingIdentity);
            }
        }
        if models.insert(reference.clone(), model).is_some() {
            return Err(CatalogError::ConflictingIdentity);
        }
    }
    if record_count > limits.records_max {
        return Err(CatalogError::LimitExceeded);
    }
    let mut model_aliases = BTreeMap::new();
    let mut runtime_aliases = BTreeMap::new();
    for ((kind, name), target) in aliases {
        if kind == "model" {
            if model_aliases.insert(name, target).is_some() {
                return Err(CatalogError::ConflictingIdentity);
            }
        } else if runtime_aliases.insert(name, target).is_some() {
            return Err(CatalogError::ConflictingIdentity);
        }
    }
    let evidence_attachments =
        evidence_attachment::validate_attachments(&documents, &models, &runtimes)?;
    let catalog = Catalog {
        evidence_attachments,
        revision: catalog_revision(document_rows.into_iter().chain(alias_rows)),
        models,
        runtimes,
        tasks,
        model_aliases,
        runtime_aliases,
        limits,
    };
    validate_detail_budgets(&catalog)?;
    Ok(catalog)
}

fn validate_detail_budgets(catalog: &Catalog) -> Result<(), CatalogError> {
    for model in catalog.models.values() {
        let mut observations = Vec::with_capacity(model.tasks.len());
        for binding in &model.tasks {
            let (scope, evidence, tested) = for_model_binding(catalog, model, binding, None)
                .map_err(|_| CatalogError::InvalidPackage)?;
            observations.push(observe(
                &scope,
                &ObservationFacts::phase_two(&scope),
                evidence,
                tested,
            ));
        }
        let item = ModelDetail {
            summary: ModelSummary {
                id: model.id.clone(),
                support_ref: model.support_ref.clone(),
                description: model.description.clone(),
                test_only: model.test_only,
                observations,
            },
            declaration: model.declaration.clone(),
            schemas: model.schemas.clone(),
        };
        ensure_detail_budget(&item, catalog.limits.detail_bytes_max)?;
    }
    for runtime in catalog.runtimes.values() {
        let (scope, evidence, tested) = for_runtime(runtime);
        let item = RuntimeDetail {
            summary: RuntimeSummary {
                id: runtime.id.clone(),
                runtime_ref: runtime.runtime_ref.clone(),
                description: runtime.description.clone(),
                test_only: runtime.test_only,
                observations: vec![observe(
                    &scope,
                    &ObservationFacts::phase_two(&scope),
                    evidence,
                    tested,
                )],
            },
            declaration: runtime.declaration.clone(),
        };
        ensure_detail_budget(&item, catalog.limits.detail_bytes_max)?;
    }
    for binding in catalog.tasks.values() {
        let model = catalog
            .models
            .get(&binding.support_ref)
            .ok_or(CatalogError::InvalidPackage)?;
        let (scope, evidence, tested) = for_model_binding(catalog, model, binding, None)
            .map_err(|_| CatalogError::InvalidPackage)?;
        let item = TaskBindingDetail {
            id: binding.id.clone(),
            task: binding.task.clone(),
            support_ref: binding.support_ref.clone(),
            description: binding.description.clone(),
            test_only: model.test_only,
            observations: vec![observe(
                &scope,
                &ObservationFacts::phase_two(&scope),
                evidence,
                tested,
            )],
            binding: binding.binding.clone(),
            schemas: binding.schemas.clone(),
        };
        ensure_detail_budget(&item, catalog.limits.detail_bytes_max)?;
    }
    Ok(())
}

fn ensure_detail_budget<T: Serialize>(item: &T, maximum: usize) -> Result<(), CatalogError> {
    match serde_json::to_vec(item) {
        Ok(bytes) if bytes.len() <= maximum => Ok(()),
        _ => Err(CatalogError::LimitExceeded),
    }
}

#[cfg(test)]
mod reference_work_regressions {
    use super::*;
    use serde_json::json;

    #[test]
    fn runtime_rights_sources_are_credential_free() {
        for (source, valid) in [
            ("https://example.org/license", true),
            ("https://user:secret@example.org/license", false),
            ("https://user@example.org/license", false),
            ("https://@example.org/license", false),
        ] {
            let rights: Value = json!([{
                "id":"license", "component_ids":[], "license":"MIT", "notices":[],
                "source":source, "access_prerequisites":[], "distribution":"unknown",
                "unresolved":[]
            }])
            .into();
            assert_eq!(
                validate_runtime_rights(&rights, &BTreeSet::new()).is_ok(),
                valid
            );
        }
    }

    #[test]
    fn shared_reference_graph_does_not_expand_every_path() {
        // A small acyclic document describes 8^12 paths. It must remain cheap
        // without reducing the accepted reference or container-depth limits.
        let mut defs = serde_json::Map::new();
        for level in 0..12 {
            let child = if level == 11 {
                json!({"type":"boolean"})
            } else {
                json!({"$ref":format!("#/$defs/node{}", level + 1)})
            };
            let props: serde_json::Map<String, serde_json::Value> = (0..8)
                .map(|index| (format!("child{index}"), child.clone()))
                .collect();
            defs.insert(
                format!("node{level}"),
                json!({
                    "type":"object", "properties":props, "additionalProperties":false
                }),
            );
        }
        let schema: Value = json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "type":"object", "properties":{"root":{"$ref":"#/$defs/node0"}},
            "additionalProperties":false, "$defs":defs, "default":{}
        })
        .into();
        assert!(validate_schema_refs(&schema).is_ok());
        let mut unresolved = Vec::new();
        assert!(validate_schema_tree(&schema, &schema, &mut unresolved, "schema", 0).is_ok());
        assert!(unresolved.is_empty());

        let mut unknown = schema;
        unknown["$defs"]["node11"]["properties"]["child0"]["future"] = Value::Bool(true);
        assert!(validate_schema_refs(&unknown).is_ok());
        assert!(validate_schema_tree(&unknown, &unknown, &mut unresolved, "schema", 0).is_ok());
        assert!(!unresolved.is_empty());
    }

    #[test]
    fn shared_targets_retain_each_paths_reference_and_container_limits() {
        let mut defs = serde_json::Map::new();
        defs.insert("shared".into(), json!({"type":"boolean"}));
        for index in 0..16 {
            let next = if index == 15 {
                "shared".into()
            } else {
                format!("node{}", index + 1)
            };
            defs.insert(
                format!("node{index}"),
                json!({"$ref":format!("#/$defs/{next}")}),
            );
        }
        // The shared target is first checked on a short path, then a path over 16 edges.
        let schema: Value = json!({"type":"object", "additionalProperties":false,
            "properties":{"a":{"$ref":"#/$defs/shared"},"b":{"$ref":"#/$defs/node0"}},
            "$defs":defs})
        .into();
        assert!(validate_schema_refs(&schema).is_err());

        let mut shared = json!({"type":"boolean"});
        for _ in 0..30 {
            shared = json!({"type":"array", "items":shared});
        }
        let schema: Value = json!({"type":"object", "additionalProperties":false,
            "properties":{"a":{"$ref":"#/$defs/shared"},"b":{"type":"array",
                "items":{"type":"array","items":{"$ref":"#/$defs/shared"}}}},
            "$defs":{"shared":shared}})
        .into();
        assert!(validate_schema_refs(&schema).is_err());
    }
}
