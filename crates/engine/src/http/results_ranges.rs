use super::access;
use axum::http::header::{HeaderName, HeaderValue, IF_RANGE, RANGE};
use axum::http::{HeaderMap, Method};

const ARTIFACT_READ: HeaderName = HeaderName::from_static("dissect3d-artifact-read");

pub(super) struct ArtifactRead<'a> {
    pub(super) negotiated: bool,
    range: Option<ByteRange>,
    if_range: Option<&'a HeaderValue>,
}

impl<'a> ArtifactRead<'a> {
    pub(super) fn parse(method: &Method, headers: &'a HeaderMap) -> Result<Self, ()> {
        if access::has_unsupported_read_encoding(headers) {
            return Err(());
        }
        let negotiated = *method == Method::GET && headers.contains_key(ARTIFACT_READ);
        if !negotiated {
            return if headers.contains_key(RANGE) {
                Err(())
            } else {
                Ok(Self {
                    negotiated,
                    range: None,
                    if_range: None,
                })
            };
        }
        if !access::exact_single_header(headers, ARTIFACT_READ, b"single-range-v1") {
            return Err(());
        }
        let range = single_header(headers, RANGE)?
            .map(ByteRange::parse)
            .transpose()?;
        let if_range = single_header(headers, IF_RANGE)?;
        Ok(Self {
            negotiated,
            range,
            if_range,
        })
    }

    pub(super) fn slice(&self, total: u64, etag: &str) -> Result<Option<ArtifactSlice>, ()> {
        if self
            .if_range
            .is_some_and(|validator| validator.as_bytes() != etag.as_bytes())
        {
            return Ok(None);
        }
        self.range
            .as_ref()
            .map(|range| range.resolve(total))
            .transpose()
    }
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Result<Option<&HeaderValue>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

enum ByteRange {
    From { start: u64, last: Option<u64> },
    Suffix(u64),
}

impl ByteRange {
    fn parse(value: &HeaderValue) -> Result<Self, ()> {
        let (unit, bounds) = value.to_str().map_err(|_| ())?.split_once('=').ok_or(())?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(());
        }
        let (start, end) = bounds.split_once('-').ok_or(())?;
        if start.is_empty() {
            return Ok(Self::Suffix(decimal_to_u64(decimal_digits(end)?)));
        }
        let start = decimal_digits(start)?;
        let last = if end.is_empty() {
            None
        } else {
            let end = decimal_digits(end)?;
            // Preserve ordering beyond u64 before saturating values used for clipping.
            if (start.len(), start) > (end.len(), end) {
                return Err(());
            }
            Some(decimal_to_u64(end))
        };
        Ok(Self::From {
            start: decimal_to_u64(start),
            last,
        })
    }

    fn resolve(&self, total: u64) -> Result<ArtifactSlice, ()> {
        let (start, end) = match *self {
            Self::From { start, last } if start < total => (
                start,
                last.map_or(total, |last| last.saturating_add(1).min(total)),
            ),
            Self::Suffix(count) if count != 0 && total != 0 => (total.saturating_sub(count), total),
            _ => return Err(()),
        };
        Ok(ArtifactSlice { start, end, total })
    }
}

fn decimal_digits(value: &str) -> Result<&str, ()> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    Ok(value.trim_start_matches('0'))
}

fn decimal_to_u64(digits: &str) -> u64 {
    if digits.is_empty() {
        0
    } else {
        digits.parse().unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy)]
pub(super) struct ArtifactSlice {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) total: u64,
}

impl From<u64> for ArtifactSlice {
    fn from(total: u64) -> Self {
        Self {
            start: 0,
            end: total,
            total,
        }
    }
}
