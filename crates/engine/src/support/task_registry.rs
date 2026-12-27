//! Only engine code installs validators. Package bytes name an existing binding.
use crate::domain::{adapter_platform::TaskShape, publication_policy::PublicationLimitsMode};
use crate::publication::validator::{MESH_COPY, OutputValidator, PART_SET, WHOLE_MESH};
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaskType(String);

#[derive(Clone)]
pub(crate) struct TaskBinding {
    id: TaskType,
    wire_alias: String,
    schema: &'static str,
    policy: PublicationLimitsMode,
    validator: &'static dyn OutputValidator,
    managed: bool,
}

impl TaskBinding {
    pub(crate) fn check_output(
        &self,
        policy: PublicationLimitsMode,
        schema: &str,
    ) -> Result<(), RegistryError> {
        (self.policy == policy && self.schema == schema)
            .then_some(())
            .ok_or(RegistryError)
    }
    pub(crate) fn validator(&self) -> &'static dyn OutputValidator {
        self.validator
    }
    pub(crate) fn policy(&self) -> PublicationLimitsMode {
        self.policy
    }
    pub(crate) fn identity(&self) -> TaskType {
        self.id.clone()
    }
    pub(crate) fn alias(&self) -> &str {
        &self.wire_alias
    }
    pub(crate) fn managed_alias(&self) -> Option<&str> {
        self.managed.then_some(&self.wire_alias)
    }
}

#[derive(Clone, Default)]
pub(crate) struct TaskRegistry(Vec<TaskBinding>);

#[derive(Debug)]
pub(crate) struct RegistryError;

impl TaskRegistry {
    pub(crate) fn register(&mut self, binding: TaskBinding) -> Result<(), RegistryError> {
        let (name, revision) = binding.id.0.split_once('@').ok_or(RegistryError)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || revision
                .parse::<u32>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == revision)
                .is_none()
            || binding.wire_alias.trim().is_empty()
            || !binding
                .validator
                .accepts(&binding.id.0, binding.schema, binding.policy)
            || self
                .0
                .iter()
                .any(|b| b.id == binding.id || b.wire_alias == binding.wire_alias)
        {
            return Err(RegistryError);
        }
        self.0.push(binding);
        Ok(())
    }

    pub(crate) fn resolve(&self, wire: &str) -> Option<&TaskBinding> {
        self.0.iter().find(|b| b.wire_alias == wire)
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn register_fixture(
        &mut self,
        id: &str,
        schema: &'static str,
        validator: &'static dyn OutputValidator,
    ) -> Result<(), RegistryError> {
        self.register(TaskBinding {
            id: TaskType(id.into()),
            wire_alias: id.into(),
            schema,
            policy: PublicationLimitsMode::Rp01,
            validator,
            managed: false,
        })
    }
}

pub(crate) const COPY: &str = "dissect3d.test.mesh-copy";
pub(crate) const WHOLE_MESH_ALIAS: &str = "dissect3d.mesh.glb-copy@1";
static BUILTINS: LazyLock<TaskRegistry> = LazyLock::new(|| {
    let mut registry = TaskRegistry::default();
    for (shape, name) in [
        (TaskShape::ImagePartCount, "image_count"),
        (TaskShape::ImagePartMask, "image_mask"),
        (TaskShape::MeshPartSegmentation, "mesh_segment"),
        (TaskShape::MeshPartCompletion, "mesh_complete"),
    ] {
        assert!(
            registry
                .register(TaskBinding {
                    id: TaskType(format!("dissect3d.part_set.{name}@1")),
                    wire_alias: shape.as_str().into(),
                    schema: "part-set-1.0",
                    policy: PublicationLimitsMode::PartSet10,
                    validator: &PART_SET,
                    managed: true,
                })
                .is_ok()
        );
    }
    assert!(
        registry
            .register(TaskBinding {
                id: TaskType(format!("{COPY}@1")),
                wire_alias: COPY.into(),
                schema: dissect3d_api::RESULT_CONTRACT,
                policy: PublicationLimitsMode::Rp01,
                validator: &MESH_COPY,
                managed: false,
            })
            .is_ok()
    );
    assert!(
        registry
            .register(TaskBinding {
                id: TaskType(WHOLE_MESH_ALIAS.into()),
                wire_alias: WHOLE_MESH_ALIAS.into(),
                schema: dissect3d_api::WHOLE_MESH_SCHEMA,
                policy: PublicationLimitsMode::Rp01,
                validator: &WHOLE_MESH,
                managed: true,
            })
            .is_ok()
    );
    registry
});

pub(crate) fn builtin(wire: &str) -> Option<&'static TaskBinding> {
    active().resolve(wire)
}

#[cfg(feature = "test-support")]
static EXTENDED: std::sync::OnceLock<TaskRegistry> = std::sync::OnceLock::new();

#[cfg(feature = "test-support")]
pub(crate) fn fixture_registry() -> TaskRegistry {
    BUILTINS.clone()
}

#[cfg(feature = "test-support")]
pub(crate) fn activate(registry: TaskRegistry) -> Result<(), RegistryError> {
    EXTENDED.set(registry).map_err(|_| RegistryError)
}

fn active() -> &'static TaskRegistry {
    #[cfg(feature = "test-support")]
    if let Some(registry) = EXTENDED.get() {
        return registry;
    }
    &BUILTINS
}

#[cfg(feature = "test-support")]
impl TaskType {
    pub(crate) fn binding(&self) -> Option<&'static TaskBinding> {
        active().0.iter().find(|b| b.id == *self)
    }
}

impl super::TaskBindingRecord {
    pub(crate) fn registered_shape(&self) -> Option<TaskShape> {
        let binding = self.registered()?;
        self.task_shape
            .filter(|shape| shape.as_str() == binding.alias())
    }

    pub(crate) fn registered(&self) -> Option<&'static TaskBinding> {
        let validator = &self.binding["validator"];
        let wire = if validator["id"] == dissect3d_api::TEST_OUTPUT_VALIDATOR_ID {
            COPY
        } else {
            self.task_shape
                .map(TaskShape::as_str)
                .or_else(|| self.binding["task_shape"].as_str())?
        };
        let binding = builtin(wire)?;
        let (id, revision) = binding.validator.identity();
        (validator["id"] == id && validator["revision"] == revision).then_some(binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_validator_cannot_switch_preparation_policy() {
        let binding = builtin("image_part_count").unwrap();
        assert!(
            binding
                .check_output(PublicationLimitsMode::Rp01, "rp-0.1")
                .is_err()
        );
        assert!(
            binding
                .check_output(PublicationLimitsMode::PartSet10, "part-set-2.0")
                .is_err()
        );
        assert!(
            binding
                .check_output(PublicationLimitsMode::PartSet10, "part-set-1.0")
                .is_ok()
        );
    }

    #[test]
    fn bindings_are_unique_and_validator_compatible() {
        let mut registry = TaskRegistry::default();
        let binding = builtin("image_part_count").unwrap().clone();
        assert_eq!(binding.id.0, "dissect3d.part_set.image_count@1");
        assert!(registry.register(binding.clone()).is_ok());
        let mut other = binding.clone();
        other.wire_alias = "duplicate".into();
        assert!(registry.register(other).is_err());
        let mut other = builtin("image_part_mask").unwrap().clone();
        other.wire_alias = binding.wire_alias.clone();
        assert!(registry.register(other).is_err());
        let mut incompatible = binding.clone();
        incompatible.schema = "part-set-2.0";
        assert!(TaskRegistry::default().register(incompatible).is_err());
        assert!(registry.resolve("unknown").is_none());
        assert!(builtin("dissect3d.test.mesh-copy").is_some());
    }
}
