//! Fills a database as the releases up to its own could, and compares what it stores.
//!
//! An upgrade may add columns and tables but must leave every stored value alone. The comparison
//! therefore keeps the columns it saw before the upgrade, and [`ADDED`] says what old rows hold in
//! the new ones.

use super::releases::{Release, upgradable};
use anyhow::{Context, Result, ensure};
use sqlx::{AssertSqlSafe, PgConnection};
use std::{fmt::Write as _, path::Path};

/// What a row of an older release holds in the columns that came later, as SQL over that row.
/// Every other new column has to be null.
const ADDED: &[(&str, &str)] = &[
    ("identity_provider_audit_log.action", "'change'"),
    ("identity_providers.company_hours", "24"),
    ("identity_providers.new_people", "'nobody'"),
    ("oauth_authorization_requests.provider_hint_used", "false"),
    ("oauth_authorization_requests.unmet_count", "0"),
    (
        "oauth_clients.auth_method",
        "CASE client_type WHEN 'public' THEN 'none' WHEN 'confidential' THEN 'client_secret_basic' END",
    ),
    ("provider_exchanges.human", "false"),
    ("user_mfa_bootstrap_sessions.from_origin", "false"),
    ("user_mfa_challenge_sessions.from_origin", "false"),
    ("user_sessions.from_origin", "false"),
];

/// Each table with its columns.
type Columns = Vec<(String, Vec<String>)>;

/// What a database stored at one time.
pub(super) struct Stored {
    columns: Columns,
    rows: Vec<String>,
}

impl Stored {
    pub(super) async fn now(admin: &mut PgConnection) -> Result<Self> {
        let columns = columns(&mut *admin).await?;
        let rows = rows(admin, &columns).await?;
        Ok(Self { columns, rows })
    }

    /// Requires that the same rows are there, as far as they have the same columns.
    pub(super) async fn unchanged(&self, admin: &mut PgConnection) -> Result<()> {
        assert_eq!(
            rows(admin, &self.columns).await?,
            self.rows,
            "stored data changed"
        );
        Ok(())
    }

    /// Requires that new columns hold what [`ADDED`] says and that new tables are empty.
    pub(super) async fn added_as_intended(&self, admin: &mut PgConnection) -> Result<()> {
        for (table, columns) in columns(&mut *admin).await? {
            let Some((_, known)) = self.columns.iter().find(|(name, _)| *name == table) else {
                let rows: i64 =
                    sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM \"{table}\"")))
                        .fetch_one(&mut *admin)
                        .await?;
                ensure!(rows == 0, "the new table {table} has {rows} rows");
                continue;
            };
            for column in columns.iter().filter(|column| !known.contains(column)) {
                let name = format!("{table}.{column}");
                let intended = ADDED
                    .iter()
                    .find(|(added, _)| *added == name)
                    .map_or("NULL", |(_, value)| value);
                let others: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
                    "SELECT to_jsonb(held)::text FROM \"{table}\" AS held
                     WHERE \"{column}\"::text IS DISTINCT FROM ({intended})::text"
                )))
                .fetch_all(&mut *admin)
                .await?;
                ensure!(
                    others.is_empty(),
                    "{name} should be {intended} in the old rows {others:?}"
                );
            }
        }
        Ok(())
    }
}

/// Adds the rows of every release up to this one. `password` is the record of Alice's password.
pub(super) async fn fill(
    admin: &mut PgConnection,
    release: Release,
    issuer: &str,
    password: &[u8],
) -> Result<()> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration_server/upgrade");
    let record = password.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    });
    for earlier in upgradable()? {
        // Not every release can store something new.
        let file = folder.join(format!("{}.sql", earlier.name));
        if earlier.revision <= release.revision && file.exists() {
            let script = std::fs::read_to_string(&file)?
                .replace("https://issuer.example", issuer)
                .replace("{password}", &format!("'\\x{record}'"));
            sqlx::raw_sql(AssertSqlSafe(script))
                .execute(&mut *admin)
                .await
                .with_context(|| format!("{} in {}", file.display(), release.name))?;
        }
    }
    let empty: Vec<String> = Stored::now(admin)
        .await?
        .rows
        .into_iter()
        .filter(|row| row.ends_with(" 0 -"))
        .collect();
    ensure!(
        empty.is_empty(),
        "{} has tables without a row: {empty:?}",
        release.name
    );
    Ok(())
}

/// Every table and its columns, without the one that records the upgrade itself.
async fn columns(admin: &mut PgConnection) -> Result<Columns> {
    Ok(sqlx::query_as(
        "SELECT relname::text, array_agg(attname::text ORDER BY attname) FROM pg_class
         JOIN pg_attribute ON attrelid = pg_class.oid AND attnum > 0 AND NOT attisdropped
         WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND relname <> 'schema_revisions'
         GROUP BY relname ORDER BY relname",
    )
    .fetch_all(admin)
    .await?)
}

/// The number of rows and a hash of these columns for each table, which finds any changed value.
async fn rows(admin: &mut PgConnection, tables: &Columns) -> Result<Vec<String>> {
    let each: Vec<String> = tables
        .iter()
        .map(|(table, columns)| {
            format!(
                "SELECT concat_ws(' ', '{table}', count(*), coalesce(md5(string_agg(entry, ',' ORDER BY entry)), '-'))
                 FROM (SELECT to_jsonb(kept)::text AS entry FROM (SELECT \"{}\" FROM \"{table}\") AS kept) AS entries",
                columns.join("\", \"")
            )
        })
        .collect();
    Ok(
        sqlx::query_scalar(AssertSqlSafe(each.join(" UNION ALL ") + " ORDER BY 1"))
            .fetch_all(admin)
            .await?,
    )
}
