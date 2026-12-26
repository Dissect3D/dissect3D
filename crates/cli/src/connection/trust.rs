//! A protected installation pin that is independent of the credential format.

use super::{ConnectionError, ControlLease, DiscoveredEngine, Profile};
use dissect3d_api::{InstallationId, decode_json};
use dissect3d_platform::{PlatformError, RelativePath};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const TRUST_FILE: &str = "trust.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileTrustPin {
    root_binding: String,
    installation_id: InstallationId,
    anchor_sha256: [u8; 32],
}

impl ProfileTrustPin {
    fn from_engine(engine: &DiscoveredEngine) -> Result<Self, ConnectionError> {
        let discovery = &engine.discovery;
        let anchor_sha256 = Sha256::digest(&discovery.trust_anchor_der).into();
        let pin = Self {
            root_binding: engine.root_binding.clone(),
            installation_id: discovery.installation_id.clone(),
            anchor_sha256,
        };
        if pin.anchor_sha256.as_slice() != discovery.trust_anchor_sha256 {
            return Err(ConnectionError::Incompatible);
        }
        Ok(pin)
    }

    fn verify(&self, engine: &DiscoveredEngine) -> Result<(), ConnectionError> {
        if self != &Self::from_engine(engine)? {
            return Err(ConnectionError::Incompatible);
        }
        Ok(())
    }
}

impl Profile {
    /// Keep the original profile layout for its first pinned data root. An
    /// explicitly different root gets independent state below that directory.
    /// Discovery never supplies the selector, so changing a live installation
    /// or its anchor cannot silently select a fresh profile.
    pub(crate) fn state_key(
        config: &std::path::Path,
        root: &std::path::Path,
    ) -> std::path::PathBuf {
        let binding = super::connection_binding(root);
        let primary =
            Self::open_existing(config).and_then(|profile| profile.read_required_trust_pin());
        if primary.is_ok_and(|pin| pin.root_binding != binding) {
            let mut directory = config.as_os_str().to_owned();
            directory.push(".state");
            return std::path::PathBuf::from(directory).join(format!("root-{binding}"));
        }
        config.to_owned()
    }

    pub(super) fn load_trust_pin(&self) -> Result<Option<ProfileTrustPin>, ConnectionError> {
        let path = RelativePath::parse(TRUST_FILE).map_err(|_| ConnectionError::Storage)?;
        match self.root.read_file(&path, 1024) {
            Ok(bytes) => decode_json(&bytes)
                .map(Some)
                .map_err(|_| ConnectionError::Invalid),
            Err(PlatformError::NotFound) => Ok(None),
            Err(_) => Err(ConnectionError::Storage),
        }
    }

    /// Verify the selected installation before an authenticated operation.
    pub(crate) fn require_trust_pin(
        &self,
        engine: &DiscoveredEngine,
    ) -> Result<(), ConnectionError> {
        self.read_required_trust_pin()?.verify(engine)
    }

    pub(super) fn read_required_trust_pin(&self) -> Result<ProfileTrustPin, ConnectionError> {
        self.load_trust_pin()?
            .ok_or(ConnectionError::TrustConfirmationRequired)
    }

    /// Record a first pin from a connection already verified over local IPC.
    /// An existing pin is immutable through both setup and explicit verification.
    pub(crate) fn pin_trust(
        &self,
        lease: &ControlLease<'_>,
        engine: &mut DiscoveredEngine,
    ) -> Result<(), ConnectionError> {
        lease.require(self)?;
        let pin = ProfileTrustPin::from_engine(engine)?;
        if let Some(previous) = self.load_trust_pin()? {
            previous.verify(engine)?;
        } else {
            if self
                .load()?
                .is_some_and(|credential| credential.installation_id != pin.installation_id)
                || self
                    .load_pending_stop()?
                    .is_some_and(|stop| stop.installation_id != pin.installation_id)
            {
                return Err(ConnectionError::Incompatible);
            }
            let bytes = serde_json::to_vec(&pin).map_err(|_| ConnectionError::Invalid)?;
            let path = RelativePath::parse(TRUST_FILE).map_err(|_| ConnectionError::Storage)?;
            self.root
                .write_atomic(&path, &bytes)
                .map_err(|_| ConnectionError::Storage)?;
        }
        engine.trust_pin = Ok(pin);
        Ok(())
    }
}

impl DiscoveredEngine {
    pub(super) fn require_trust_pin(&self) -> Result<(), ConnectionError> {
        self.trust_pin
            .as_ref()
            .map_err(|error| *error)?
            .verify(self)
    }
}

#[cfg(test)]
#[path = "trust_regressions.rs"]
mod regressions;
