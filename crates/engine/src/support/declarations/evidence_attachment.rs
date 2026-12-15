//! Closed conformance receipts in the pinned catalog document closure.

use super::*;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceAttachment {
    receipt_version: String,
    pub(crate) support_ref: String,
    support_doc_sha256: ContentDigest,
    pub(crate) runtime_ref: String,
    runtime_doc_sha256: ContentDigest,
    pub(crate) variant: String,
    pub(crate) task_id: String,
    pub(crate) task_version: String,
    adapter: AdapterIdentity,
    asset_digests: Vec<ContentDigest>,
    runtime_component_digests: Vec<ContentDigest>,
    pub(crate) host_scope: HardwareClass,
    pub(crate) conformance_kit_version: String,
    required_checks: BTreeMap<CheckId, PassingCheck>,
    observed_at: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterIdentity {
    id: String,
    revision: String,
    sha256: ContentDigest,
    interface_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize)]
#[serde(
    tag = "accelerator_kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum HardwareClass {
    NvidiaCuda {
        os: String,
        os_build: String,
        arch: String,
        pci_vendor_id: String,
        pci_device_id: String,
        pci_subsystem_id: String,
        driver_version: String,
    },
    AppleMps {
        os: String,
        os_build: String,
        arch: String,
        soc_model: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PassingCheck {
    Pass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckId {
    ProtocolLegalityAndWireFixtures,
    DeclarationValidity,
    AdmissionRejection,
    OfflineNetworkDenied,
    CancellationAndCleanup,
    PartSetValidation,
    UndeclaredFallbackDisabled,
    ProvenanceCompleteness,
}

impl HardwareClass {
    pub(crate) fn validate_and_normalize(&mut self) -> bool {
        let pci = |value: &str, digits| {
            value.strip_prefix("0x").is_some_and(|part| {
                part.len() == digits && part.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        };
        let bounded = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value.trim() == value
                && !value.chars().any(char::is_control)
        };
        match self {
            Self::NvidiaCuda {
                os,
                os_build,
                arch,
                pci_vendor_id,
                pci_device_id,
                pci_subsystem_id,
                driver_version,
            } => {
                let valid = os == "windows"
                    && arch == "x86_64"
                    && bounded(os_build)
                    && pci(pci_vendor_id, 4)
                    && pci(pci_device_id, 4)
                    && pci(pci_subsystem_id, 8)
                    && bounded(driver_version)
                    && driver_version.split('.').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    });
                if valid {
                    pci_vendor_id.make_ascii_lowercase();
                    pci_device_id.make_ascii_lowercase();
                    pci_subsystem_id.make_ascii_lowercase();
                }
                valid
            }
            Self::AppleMps {
                os,
                os_build,
                arch,
                soc_model,
            } => os == "macos" && arch == "aarch64" && bounded(os_build) && bounded(soc_model),
        }
    }
}

pub(super) fn validate_attachments(
    documents: &BTreeMap<(String, String), RawDocument>,
    models: &BTreeMap<String, ModelRecord>,
    runtimes: &BTreeMap<String, RuntimeRecord>,
) -> Result<Vec<EvidenceAttachment>, CatalogError> {
    let mut attachments = Vec::new();
    let mut associations = BTreeSet::new();
    for ((kind, _), raw) in documents {
        if kind != "evidence_attachment" {
            continue;
        }
        // A serde struct can also decode from a positional array.
        if raw.value.as_object().is_none() || raw.value["adapter"].as_object().is_none() {
            return Err(CatalogError::InvalidPackage);
        }
        let mut receipt: EvidenceAttachment =
            decode_json(&raw.bytes).map_err(|_| CatalogError::InvalidPackage)?;
        let key = TaskKey::new(&receipt.task_id, &receipt.task_version)
            .map_err(|_| CatalogError::InvalidPackage)?;
        let model = models
            .get(&receipt.support_ref)
            .ok_or(CatalogError::InvalidPackage)?;
        let runtime = runtimes
            .get(&receipt.runtime_ref)
            .ok_or(CatalogError::InvalidPackage)?;
        let adapter = &model.declaration["adapter"];
        let variant_matches = super::super::compatibility::structurally_compatible(
            &model.declaration,
            &key,
            &receipt.runtime_ref,
            &receipt.variant,
        );
        let assets = asset_digests(model)?;
        let components = component_digests(runtime)?;
        let target_matches = runtime.realization.as_ref().is_none_or(|realization| {
            let kind = match receipt.host_scope {
                HardwareClass::NvidiaCuda { .. } => DeclaredAccelerator::NvidiaCuda,
                HardwareClass::AppleMps { .. } => DeclaredAccelerator::AppleMps,
            };
            realization.accelerator_target.kind == kind
        });
        if receipt.receipt_version != "1.0"
            || receipt.required_checks.len() != 8
            || model.document_sha256 != receipt.support_doc_sha256.as_str()
            || runtime.document_sha256 != receipt.runtime_doc_sha256.as_str()
            || !variant_matches
            || !target_matches
            || adapter["id"] != receipt.adapter.id
            || adapter["revision"] != receipt.adapter.revision
            || adapter["sha256"] != receipt.adapter.sha256.as_str()
            || adapter["interface_version"] != receipt.adapter.interface_version
            || !matches_digest_set(&receipt.asset_digests, &assets)
            || !matches_digest_set(&receipt.runtime_component_digests, &components)
            || !receipt.host_scope.validate_and_normalize()
            || !valid_kit_version(&receipt.conformance_kit_version)
            || !valid_rfc3339(&receipt.observed_at)
        {
            return Err(CatalogError::InvalidPackage);
        }
        if !associations.insert((
            receipt.support_ref.clone(),
            receipt.runtime_ref.clone(),
            receipt.variant.clone(),
            receipt.task_id.clone(),
            receipt.task_version.clone(),
            receipt.host_scope.clone(),
            receipt.conformance_kit_version.clone(),
        )) {
            return Err(CatalogError::ConflictingIdentity);
        }
        attachments.push(receipt);
    }
    Ok(attachments)
}

fn matches_digest_set(actual: &[ContentDigest], expected: &BTreeSet<&str>) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .map(ContentDigest::as_str)
            .collect::<BTreeSet<_>>()
            == *expected
}

fn asset_digests(model: &ModelRecord) -> Result<BTreeSet<&str>, CatalogError> {
    if model.asset_closures.is_empty() {
        return model.declaration["assets"]
            .as_array()
            .ok_or(CatalogError::InvalidPackage)?
            .iter()
            .map(|asset| digest_value(&asset["sha256"]))
            .collect();
    }
    model
        .asset_closures
        .iter()
        .flat_map(|closure| &closure.files)
        .map(|file| file.sha256.as_deref().ok_or(CatalogError::InvalidPackage))
        .collect()
}

fn component_digests(runtime: &RuntimeRecord) -> Result<BTreeSet<&str>, CatalogError> {
    if let Some(realization) = &runtime.realization {
        return Ok(realization
            .components
            .iter()
            .map(|component| component.sha256.as_str())
            .collect());
    }
    runtime.declaration["dependencies"]
        .as_array()
        .ok_or(CatalogError::InvalidPackage)?
        .iter()
        .map(|dependency| digest_value(&dependency["sha256"]))
        .collect()
}

pub(crate) fn valid_kit_version(version: &str) -> bool {
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 9
            && (part.len() == 1 || !part.starts_with('0'))
            && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    version
        .split_once('.')
        .is_some_and(|(major, minor)| valid_part(major) && valid_part(minor))
}
