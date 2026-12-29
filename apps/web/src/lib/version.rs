//! Comparison of release versions, used to tell whether the server is older than this web app.
//! It decides nothing about access.

/// Compares two `X.Y.Z` versions by number. No version counts as older; one that can't be read
/// doesn't, because a wrong warning is worse than none.
#[must_use]
pub fn is_older(server: Option<&str>, app: &str) -> bool {
    let Some(server) = server else { return true };
    parse(server)
        .zip(parse(app))
        .is_some_and(|(server, app)| server < app)
}

fn parse(version: &str) -> Option<[u64; 3]> {
    let core = version.split(['-', '+']).next()?;
    let numbers: Vec<u64> = core
        .split('.')
        .map(|part| part.parse().ok())
        .collect::<Option<_>>()?;
    numbers.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_older_compares_numbers_and_treats_no_version_as_old() {
        for (server, older) in [
            (None, true),
            (Some("0.9.9"), true),
            (Some("0.10.1"), true),
            (Some("0.10.2"), false),
            (Some("0.10.3"), false),
            (Some("1.0.0"), false),
            (Some("0.10.2+build.7"), false),
            (Some(""), false),
            (Some("0.10"), false),
            (Some("unknown"), false),
        ] {
            assert_eq!(is_older(server, "0.10.2"), older, "{server:?}");
        }
    }
}
