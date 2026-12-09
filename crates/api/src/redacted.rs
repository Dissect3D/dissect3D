//! Explicit secret access and formatting that exposes only placeholders.

use serde::{Serialize, Serializer};
use std::fmt;

/// An acquisition credential. Only explicit transport code should expose it.
#[derive(Clone)]
pub struct RedactedString(String);

impl RedactedString {
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for RedactedString {
    fn from(secret: String) -> Self {
        Self(secret)
    }
}

impl From<&str> for RedactedString {
    fn from(secret: &str) -> Self {
        Self(secret.to_owned())
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for RedactedString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// An explicitly redacted serialization of a credential.
#[derive(Clone)]
pub struct SerdeRedactedString(RedactedString);

impl From<RedactedString> for SerdeRedactedString {
    fn from(secret: RedactedString) -> Self {
        Self(secret)
    }
}

impl fmt::Debug for SerdeRedactedString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for SerdeRedactedString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Serialize for SerdeRedactedString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[redacted]")
    }
}

#[cfg(test)]
#[path = "redacted_tests.rs"]
mod tests;
