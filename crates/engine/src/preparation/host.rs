//! Live host facts compared by the admission gate and readiness checks.

use super::gate::{HostAccelerator, HostArch, HostFacts, HostOs};
use crate::Store;
#[cfg(test)]
use crate::domain::preparation::ReadinessScope;
use crate::domain::preparation::{InstallationHmacKey, ReadinessScopeV2, StoredReadinessScope};
use crate::resources::{PrivateDeviceSnapshot, ResourceMonitor};
use crate::support::evidence::{ACTIVE_CONFORMANCE_KIT_VERSION, HardwareClass};
use dissect3d_api::{AcceleratorKind, ProbeStatus};
use std::sync::Arc;

/// Where admission reads host facts. A fixed host is composed only by tests.
#[derive(Clone)]
pub(crate) enum HostSource {
    Live(Arc<ResourceMonitor>),
    /// Use the real monitor and scope derivation with a controlled host tuple.
    #[cfg(test)]
    ControlledLive(Arc<ResourceMonitor>, HostOs, HostArch),
    #[cfg(test)]
    Fixed(HostFacts),
    #[cfg(test)]
    FixedScope(HostFacts, ReadinessScope),
}

impl HostSource {
    fn monitor(&self) -> Option<&Arc<ResourceMonitor>> {
        match self {
            Self::Live(resources) => Some(resources),
            #[cfg(test)]
            Self::ControlledLive(resources, _, _) => Some(resources),
            #[cfg(test)]
            _ => None,
        }
    }

    pub(super) fn requires_current_physical_scope(&self) -> bool {
        self.monitor().is_some()
    }

    pub(crate) fn facts(&self) -> HostFacts {
        match self {
            Self::Live(resources) => live_facts(resources).0,
            #[cfg(test)]
            Self::ControlledLive(resources, os, arch) => {
                let mut facts = live_facts(resources).0;
                facts.os = *os;
                facts.arch = *arch;
                facts
            }
            #[cfg(test)]
            Self::Fixed(facts) | Self::FixedScope(facts, _) => facts.clone(),
        }
    }

    pub(crate) fn readiness_scope(&self, store: &Store) -> Option<StoredReadinessScope> {
        self.observation(store).1
    }

    pub(super) fn observation(&self, store: &Store) -> (HostFacts, Option<StoredReadinessScope>) {
        match self {
            Self::Live(resources) => {
                let (facts, selected) = live_facts(resources);
                let scope = selected
                    .as_ref()
                    .and_then(|device| observed_scope(device, store))
                    .map(StoredReadinessScope::V2);
                (facts, scope)
            }
            #[cfg(test)]
            Self::ControlledLive(resources, os, arch) => {
                let (mut facts, selected) = live_facts(resources);
                facts.os = *os;
                facts.arch = *arch;
                let scope = selected
                    .as_ref()
                    .and_then(|device| observed_scope(device, store))
                    .map(StoredReadinessScope::V2);
                (facts, scope)
            }
            #[cfg(test)]
            _ => {
                let (facts, scope) = self.snapshot();
                (facts, Some(StoredReadinessScope::V1(scope)))
            }
        }
    }

    /// Bracket a bounded verification or launch with live probe observations.
    /// Runs in the caller's blocking task while the monitor owns the probe.
    pub(super) fn fresh_observation(
        &self,
        store: &Store,
    ) -> (HostFacts, Option<StoredReadinessScope>) {
        if let Some(resources) = self.monitor()
            && !tokio::runtime::Handle::current().block_on(resources.refresh_for_preparation())
        {
            return (self.facts(), None);
        }
        self.observation(store)
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> (HostFacts, ReadinessScope) {
        match self {
            Self::Live(resources) | Self::ControlledLive(resources, _, _) => {
                let (facts, selected) = live_facts(resources);
                let scope = ReadinessScope {
                    accelerator_identity: selected.as_ref().map(|device| device.ordinal.clone()),
                    driver_version: selected
                        .filter(|device| device.kind == AcceleratorKind::Cuda)
                        .map(|device| device.driver)
                        .filter(|driver| !driver.is_empty()),
                    ..ReadinessScope::default()
                };
                (facts, scope)
            }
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

fn live_facts(resources: &ResourceMonitor) -> (HostFacts, Option<PrivateDeviceSnapshot>) {
    let (status, mut devices) = resources.preparation_devices();
    let cuda = devices
        .iter()
        .position(|device| device.kind == AcceleratorKind::Cuda);
    let mps = devices
        .iter()
        .position(|device| device.kind == AcceleratorKind::Mps);
    let mut device = cuda.or(mps).map(|position| devices.swap_remove(position));
    if let Some(current) = &mut device
        && let Some(identity) = &current.physical_id
        && devices
            .iter()
            .any(|other| other.physical_id.as_ref() == Some(identity))
    {
        current.physical_id = None;
    }
    let driver_version = device
        .as_ref()
        .filter(|device| device.kind == AcceleratorKind::Cuda)
        .map(|device| device.driver.clone())
        .filter(|version| !version.is_empty());
    let accelerator = if cuda.is_some() {
        HostAccelerator::NvidiaCuda { driver_version }
    } else if mps.is_some() {
        HostAccelerator::AppleMps
    } else if status == ProbeStatus::NoSupportedAccelerator {
        HostAccelerator::CpuOnly
    } else {
        HostAccelerator::Unknown
    };
    (
        HostFacts {
            hardware_class: device
                .as_ref()
                .and_then(|device| device.hardware_class.clone()),
            os: current_os(),
            arch: current_arch(),
            accelerator,
        },
        device,
    )
}

pub(super) fn observed_scope(
    device: &PrivateDeviceSnapshot,
    store: &Store,
) -> Option<ReadinessScopeV2> {
    let key = store.installation_hmac_key().ok()?;
    device_scope(
        device.hardware_class.as_ref()?,
        &device.ordinal,
        device.physical_id.as_ref()?.as_str(),
        &key,
    )
}

fn device_scope(
    class: &HardwareClass,
    ordinal: &str,
    identity: &str,
    key: &InstallationHmacKey,
) -> Option<ReadinessScopeV2> {
    let (os, os_build, arch, kind, driver) = match class {
        HardwareClass::NvidiaCuda {
            os,
            os_build,
            arch,
            driver_version,
            ..
        } => (
            os,
            os_build,
            arch,
            AcceleratorKind::Cuda,
            Some(driver_version.clone()),
        ),
        HardwareClass::AppleMps {
            os, os_build, arch, ..
        } => (os, os_build, arch, AcceleratorKind::Mps, None),
    };
    Some(ReadinessScopeV2 {
        scope_version: 2,
        os: os.clone(),
        os_build: os_build.clone(),
        arch: arch.clone(),
        active_kit_version: ACTIVE_CONFORMANCE_KIT_VERSION.into(),
        accelerator_kind: kind,
        selected_ordinal: ordinal.to_owned(),
        driver_scope: driver,
        keyed_physical_device_hmac: key.bind_device(kind, identity).ok()?,
    })
}

#[cfg(test)]
#[path = "host_scope_tests.rs"]
mod scope_tests;

#[cfg(test)]
#[path = "host_v2_tests.rs"]
mod host_v2_tests;
