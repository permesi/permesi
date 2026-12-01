//! Anonymous volume attribution from an exact already label-verified container mount.

use jiff::Timestamp;
use std::ops::RangeInclusive;

pub(super) const PROJECTION: &str =
    "{{.Name}} {{.Anonymous}} {{.CreatedAt.Format \"2006-01-02T15:04:05.999999999Z07:00\"}}";

/// A mount alone is not ownership: require the exact name, anonymous flag, and new creation.
pub(super) fn attributable(
    bytes: &[u8],
    mounted: &str,
    lifetime: RangeInclusive<Timestamp>,
) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|line| {
        let mut fields = line.trim_end().split(' ');
        fields.next() == Some(mounted)
            && fields.next() == Some("true")
            && fields.next().is_some_and(|time| {
                time.parse::<Timestamp>()
                    .is_ok_and(|created| lifetime.contains(&created))
            })
            && fields.next().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Result, Safe as _};

    #[test]
    fn attribution_requires_a_new_exact_anonymous_volume() -> Result<()> {
        let start = "2025-01-01T00:00:00Z".parse().safe("Fixed start time.")?;
        let end = "2025-01-01T00:00:02Z".parse().safe("Fixed end time.")?;
        for line in [
            "other true 2025-01-01T00:00:01Z",
            "mounted false 2025-01-01T00:00:01Z",
            "mounted true 2024-12-31T23:59:59Z",
            "mounted true 2025-01-01T00:00:03Z",
            "mounted true unknown",
        ] {
            assert!(!attributable(line.as_bytes(), "mounted", start..=end));
        }
        assert!(attributable(
            b"mounted true 2025-01-01T00:00:01Z\n",
            "mounted",
            start..=end
        ));
        Ok(())
    }
}
