//! Live host facts compared by the admission gate and readiness checks.

use super::gate::{HostAccelerator, HostArch, HostFacts, HostOs};
use crate::domain::preparation::ReadinessScope;
use crate::resources::ResourceMonitor;
use dissect3d_api::{AcceleratorKind, ProbeStatus};
use std::collections::HashMap;
use std::sync::Arc;

/// Where admission reads host facts. A fixed host is composed only by tests.
#[derive(Clone)]
pub(crate) enum HostSource {
    Live(Arc<ResourceMonitor>),
    #[cfg(test)]
    Fixed(HostFacts),
    #[cfg(test)]
    FixedScope(HostFacts, ReadinessScope),
}

impl HostSource {
    pub(crate) fn facts(&self) -> HostFacts {
        self.snapshot().0
    }

    pub(crate) fn readiness_scope(&self) -> ReadinessScope {
        self.snapshot().1
    }

    pub(super) fn snapshot(&self) -> (HostFacts, ReadinessScope) {
        match self {
            Self::Live(resources) => live_snapshot(resources),
            #[cfg(test)]
            Self::FixedScope(facts, scope) => (facts.clone(), scope.clone()),
            #[cfg(test)]
            Self::Fixed(facts) => (
                facts.clone(),
                ReadinessScope {
                    host_os_build: Some(format!("controlled-{:?}-{:?}", facts.os, facts.arch)),
                    accelerator_identity: Some(format!("controlled-{:?}", facts.accelerator)),
                    driver_version: match &facts.accelerator {
                        HostAccelerator::NvidiaCuda { driver_version } => driver_version.clone(),
                        _ => None,
                    },
                    conformance_kit_version: Some("controlled-1".into()),
                    ..ReadinessScope::default()
                },
            ),
        }
    }
}

pub(super) fn current_os() -> HostOs {
    match std::env::consts::OS {
        "windows" => HostOs::Windows,
        "macos" => HostOs::Macos,
        "linux" => HostOs::Linux,
        _ => HostOs::Other,
    }
}

pub(super) fn current_arch() -> HostArch {
    match std::env::consts::ARCH {
        "x86_64" => HostArch::X86_64,
        "aarch64" => HostArch::Aarch64,
        _ => HostArch::Other,
    }
}

fn live_snapshot(resources: &ResourceMonitor) -> (HostFacts, ReadinessScope) {
    let inventory = resources.snapshot(&HashMap::new());
    let cuda = inventory
        .devices
        .iter()
        .find(|device| device.accelerator_kind == AcceleratorKind::Cuda);
    let mps = inventory
        .devices
        .iter()
        .find(|device| device.accelerator_kind == AcceleratorKind::Mps);
    let device = cuda.or(mps);
    let driver_version = cuda
        .map(|device| device.driver_or_os_version.clone())
        .filter(|version| !version.is_empty());
    let accelerator = if cuda.is_some() {
        HostAccelerator::NvidiaCuda {
            driver_version: driver_version.clone(),
        }
    } else if mps.is_some() {
        HostAccelerator::AppleMps
    } else if inventory.probe_status == ProbeStatus::NoSupportedAccelerator {
        HostAccelerator::CpuOnly
    } else {
        HostAccelerator::Unknown
    };
    let os = current_os();
    (
        HostFacts {
            os,
            arch: current_arch(),
            accelerator,
        },
        // Exact native build and kit revisions are populated as production
        // qualification evidence is established.
        ReadinessScope {
            accelerator_identity: device.map(|device| device.device_id.clone()),
            driver_version,
            ..ReadinessScope::default()
        },
    )
}

#[cfg(test)]
#[path = "host_scope_tests.rs"]
mod scope_tests;
