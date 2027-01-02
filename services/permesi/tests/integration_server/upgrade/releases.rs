//! The one list of releases that the upgrade tests and CI work with, and what keeps it complete.

use anyhow::{Context, Result, ensure};
use std::process::Command;

const LIST: &str = include_str!("releases.txt");

/// A release whose database this version upgrades.
#[derive(Clone, Copy)]
pub(super) struct Release {
    pub(super) name: &'static str,
    /// The revision of the Permesi schema that it creates.
    pub(super) revision: i32,
}

fn entries() -> impl Iterator<Item = (&'static str, &'static str)> {
    LIST.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(' '))
}

/// Whether this is the version of the workspace before its release: `just bump` lists it already,
/// but there is no tag to install it from. Every other version without a tag is an error.
fn is_being_made(name: &str) -> bool {
    let tag = format!("refs/tags/{name}");
    name == env!("CARGO_PKG_VERSION")
        && Command::new("git")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["rev-parse", "--quiet", "--verify", &tag])
            .output()
            .is_ok_and(|found| found.status.code() == Some(1))
}

/// Every release that can be upgraded, oldest first.
pub(super) fn upgradable() -> Result<Vec<Release>> {
    entries()
        .filter(|(name, revision)| *revision != "refused" && !is_being_made(name))
        .map(|(name, revision)| {
            let revision = revision.parse().context(name)?;
            Ok(Release { name, revision })
        })
        .collect()
}

pub(super) fn oldest() -> Result<Release> {
    let releases = upgradable()?;
    releases.first().copied().context("the list is empty")
}

pub(super) fn newest() -> Result<Release> {
    let releases = upgradable()?;
    releases.last().copied().context("the list is empty")
}

/// The last release with organizations, whose databases are refused.
pub(super) fn refused() -> Result<&'static str> {
    entries()
        .find(|(_, revision)| *revision == "refused")
        .map(|(name, _)| name)
        .context("the list names no refused release")
}

/// A version that sorts as a number. Anything else, such as "Unreleased", is none.
fn version(name: &str) -> Option<Vec<u32>> {
    name.split('.').map(|part| part.parse().ok()).collect()
}

/// The releases since `oldest` that the changelog has and the list lacks. Without a section for
/// unreleased changes the newest one is just being made and has no tag yet.
fn missing(changelog: &str, oldest: &str, listed: &[&str]) -> Vec<String> {
    let titles: Vec<&str> = changelog
        .lines()
        .filter_map(|line| line.strip_prefix("## "))
        .map(|title| title.split(" - ").next().unwrap_or(title))
        .map(|title| title.trim_matches(['[', ']', ' ']))
        .collect();
    let being_made = usize::from(titles.first().is_some_and(|title| version(title).is_some()));
    titles
        .into_iter()
        .skip(being_made)
        .filter(|title| version(title).is_some_and(|found| Some(found) >= version(oldest)))
        .filter(|title| !listed.contains(title))
        .map(str::to_owned)
        .collect()
}

#[test]
fn releases_list_has_every_release_since_the_oldest() -> Result<()> {
    let changelog = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CHANGELOG.md"));
    let listed: Vec<&str> = entries().map(|(name, _)| name).collect();
    let missing = missing(changelog, oldest()?.name, &listed);
    ensure!(
        missing.is_empty(),
        "add {missing:?} to tests/integration_server/upgrade/releases.txt"
    );
    Ok(())
}

#[test]
fn releases_missing_from_the_list_are_found() {
    let changelog = "# Changes\n## Unreleased\n## [0.7.10] - 2027-01-02\n## 0.7.9 - 2027-01-01\n## [0.6.13] - 2026-12-28";
    assert_eq!(missing(changelog, "0.7.0", &["0.7.9"]), ["0.7.10"]);
    let none: [&str; 0] = [];
    assert_eq!(missing(changelog, "0.7.0", &["0.7.9", "0.7.10"]), none);
    let released = changelog.replace("## Unreleased\n", "");
    assert_eq!(missing(&released, "0.7.0", &["0.7.9"]), none);
    assert_eq!(missing(&released, "0.7.0", &[]), ["0.7.9"]);
}

/// The number between `before` and `after`, at every place where both are on one line.
fn numbers(text: &str, before: &str, after: char) -> Vec<i32> {
    text.lines()
        .filter_map(|line| line.split_once(before)?.1.split_once(after)?.0.parse().ok())
        .collect()
}

/// The revision that an upgrade script brings.
pub(super) fn target(script: &str) -> Result<i32> {
    let named = numbers(script, " target CONSTANT INTEGER := ", ';');
    named.first().copied().context("the script names none")
}

/// The tables that a database of this revision has to have, as the scripts read them.
pub(super) fn required_tables(revision: i32) -> Result<Vec<String>> {
    let list = include_str!("../../../../../db/sql/required_tables.sql");
    let words: String = list.split('\'').skip(1).step_by(2).skip(1).collect();
    let mut tables = Vec::new();
    for line in words.split(';') {
        let (since, names) = line.split_once(": ").context("a line without a revision")?;
        if since.parse::<i32>()? <= revision {
            tables.extend(names.split_whitespace().map(str::to_owned));
        }
    }
    tables.sort();
    Ok(tables)
}

/// The revision is written down in several files, which have to agree.
#[test]
fn schema_revision_is_the_same_everywhere() -> Result<()> {
    let bootstrap = include_str!("../../../../../db/sql/preflight.sql");
    let schema = include_str!("../../../../../db/sql/02_permesi.sql");
    let upgrade = include_str!("../../../../../db/sql/upgrade_permesi.sql");
    let body = include_str!("../../../../../db/sql/upgrade_permesi_body.sql");
    let service = include_str!("../../../src/api/mod.rs");
    let revision = numbers(service, "const SCHEMA_REVISION: i32 = ", ';');
    ensure!(revision.len() == 1, "the service names no revision");
    for script in [upgrade, body] {
        assert_eq!(
            numbers(script, "target CONSTANT INTEGER := ", ';'),
            revision
        );
    }
    assert_eq!(
        numbers(bootstrap, "permesi_target CONSTANT INTEGER := ", ';'),
        revision
    );
    assert_eq!(numbers(schema, "WHERE revision > ", ')'), revision);
    assert_eq!(
        numbers(
            schema,
            "INSERT INTO schema_revisions (revision) VALUES (",
            ')'
        ),
        revision
    );
    assert_eq!(
        numbers(body, "oldest CONSTANT INTEGER := ", ';'),
        [oldest()?.revision],
        "the upgrade accepts what the tests try"
    );
    ensure!(
        upgradable()?.is_sorted_by_key(|release| (version(release.name), release.revision))
            && revision >= vec![newest()?.revision],
        "the list is out of order"
    );
    Ok(())
}

#[test]
fn only_the_version_of_the_workspace_may_lack_a_tag() {
    assert!(!is_being_made("99.0.0"));
    assert!(!is_being_made("0.7.8"));
}

#[test]
fn genesis_schema_revision_is_the_same_everywhere() -> Result<()> {
    let bootstrap = include_str!("../../../../../db/sql/preflight.sql");
    let schema = include_str!("../../../../../db/sql/01_genesis.sql");
    let upgrade = include_str!("../../../../../db/sql/upgrade_genesis.sql");
    let body = include_str!("../../../../../db/sql/upgrade_genesis_body.sql");
    let check = include_str!("../../../../../db/sql/verify_genesis.sql");
    let service = include_str!("../../../../genesis/src/api/mod.rs");
    let revision = numbers(service, "const SCHEMA_REVISION: i32 = ", ';');
    ensure!(revision.len() == 1, "the service names no revision");
    for (script, before, after) in [
        (bootstrap, "genesis_target CONSTANT INTEGER := ", ';'),
        (upgrade, "target CONSTANT INTEGER := ", ';'),
        (body, "target CONSTANT INTEGER := ", ';'),
        (schema, "WHERE revision > ", ')'),
        (
            schema,
            "INSERT INTO schema_revisions (revision) VALUES (",
            ')',
        ),
        (
            check,
            "FROM public.schema_revisions) IS DISTINCT FROM ",
            ' ',
        ),
    ] {
        assert_eq!(numbers(script, before, after), revision, "{before}");
    }
    Ok(())
}
