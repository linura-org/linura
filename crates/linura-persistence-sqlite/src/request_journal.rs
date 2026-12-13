//! Independent write-once request retention; does not change the released
//! transaction schema or reconstruct any approval/dispatch credential.

use std::cell::Cell;
use std::fmt::{Debug, Formatter};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use linura_core::{PrincipalId, RequestId};
use linura_transaction::{
    ApprovedRequestJournal, ApprovedRequestReadScope, MAX_RETAINED_INVENTORY_BYTES,
    MAX_RETAINED_INVENTORY_RECORDS, RETAINED_REQUEST_FORMAT, RetainedRequest,
    TransactionStoreError, digest_bytes,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::integrity::{SqliteIntegrityKey, canonical_field};
use crate::validation::sqlite;

const APPLICATION_ID: i64 = 0x4c4e5251; // LNRQ, distinct from transaction LNRT.
const SCHEMA: &str = include_str!("request_journal_schema.sql");
// Version 1 authenticated individual rows. It did not authenticate absence.
// Preserve those durable journals but never certify them for global retirement.
const INVENTORY_SCHEMA: &str = include_str!("request_inventory_schema.sql");
const MAX_REQUESTS: i64 = 4096;
const MAX_PAGES: i64 = 8192;
const RECORD_DOMAIN: &str = "linura.sqlite.retained-request.v1";
const IDENTITY_DOMAIN: &str = "linura.sqlite.request-journal-identity.v1";
const INVENTORY_DOMAIN: &str = "linura.sqlite.request-journal-inventory.v2";

#[derive(Clone, Copy, Eq, PartialEq)]
enum JournalVersion {
    RowAuthentication = 1,
    InventoryAuthentication = 2,
}

impl JournalVersion {
    fn read(version: i64) -> Result<Self, TransactionStoreError> {
        match version {
            1 => Ok(Self::RowAuthentication),
            2 => Ok(Self::InventoryAuthentication),
            _ => Err(corrupt()),
        }
    }
}

pub struct SqliteApprovedRequestJournal {
    connection: Connection,
    integrity_key: SqliteIntegrityKey,
    read_scope: Cell<ReadScopeState>,
}

impl Debug for SqliteApprovedRequestJournal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteApprovedRequestJournal")
            .finish_non_exhaustive()
    }
}

fn corrupt() -> TransactionStoreError {
    TransactionStoreError::Corruption("approved request journal validation failed".into())
}

impl SqliteApprovedRequestJournal {
    /// The composition root must protect the directory and this independently
    /// provisioned integrity key exactly like its transaction authority store.
    /// No transaction migration or orphan journal entry grants effect authority.
    pub fn open(
        path: impl AsRef<Path>,
        integrity_key: SqliteIntegrityKey,
    ) -> Result<Self, TransactionStoreError> {
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sqlite)?;
        connection
            .set_prepared_statement_cache_capacity(crate::VALIDATION_STATEMENT_CACHE_CAPACITY);
        connection
            .busy_timeout(Duration::from_millis(500))
            .map_err(sqlite)?;
        // Refuse foreign schemas before applying persistent journal settings.
        let application: i64 = connection
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .map_err(sqlite)?;
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(sqlite)?;
        let objects: i64 = connection
            .prepare_cached("SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
            .map_err(sqlite)?
            .query_row([], |r| r.get(0))
            .map_err(sqlite)?;
        if !((application == 0 && version == 0 && objects == 0)
            || (application == APPLICATION_ID && JournalVersion::read(version).is_ok()))
        {
            return Err(corrupt());
        }
        connection.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=128; PRAGMA journal_size_limit=524288;").map_err(sqlite)?;
        let mode: String = connection
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(sqlite)?;
        if mode != "wal" {
            return Err(corrupt());
        }
        connection
            .pragma_update(None, "max_page_count", MAX_PAGES)
            .map_err(sqlite)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite)?;
        if application == 0 {
            // Recheck under the writer lock: concurrent creators cannot replace
            // identity or silently claim another initialized database.
            let current: i64 = transaction
                .pragma_query_value(None, "application_id", |r| r.get(0))
                .map_err(sqlite)?;
            if current != 0 {
                return Err(corrupt());
            }
            transaction.execute_batch(SCHEMA).map_err(sqlite)?;
            transaction
                .execute_batch(INVENTORY_SCHEMA)
                .map_err(sqlite)?;
            transaction
                .pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(sqlite)?;
            transaction
                .pragma_update(
                    None,
                    "user_version",
                    JournalVersion::InventoryAuthentication as i64,
                )
                .map_err(sqlite)?;
            let (fingerprint, schema, canonical) =
                identity_material(&integrity_key, JournalVersion::InventoryAuthentication);
            transaction
                .execute(
                    "INSERT INTO request_journal_identity VALUES (1,1,?1,?2,?3)",
                    params![
                        fingerprint,
                        schema,
                        integrity_key.tag(IDENTITY_DOMAIN, &canonical)?.as_slice()
                    ],
                )
                .map_err(sqlite)?;
            let digest = row_set_digest(&transaction)?;
            transaction
                .execute(
                    "INSERT INTO request_inventory_seal VALUES (1,?1)",
                    [integrity_key.tag(INVENTORY_DOMAIN, &digest)?.as_slice()],
                )
                .map_err(sqlite)?;
        }
        validate_identity(&transaction, &integrity_key)?;
        transaction.commit().map_err(sqlite)?;
        let journal = Self {
            connection,
            integrity_key,
            read_scope: Cell::new(ReadScopeState::Idle),
        };
        journal.integrity_check()?;
        Ok(journal)
    }
}

fn identity_material(
    key: &SqliteIntegrityKey,
    version: JournalVersion,
) -> (String, String, Vec<u8>) {
    let fingerprint = key.fingerprint().as_str().to_owned();
    let schema = match version {
        JournalVersion::RowAuthentication => {
            digest_bytes("linura.sqlite.request-journal-schema.v1", SCHEMA.as_bytes())
        }
        JournalVersion::InventoryAuthentication => digest_bytes(
            "linura.sqlite.request-journal-schema.v2",
            [SCHEMA, INVENTORY_SCHEMA].concat().as_bytes(),
        ),
    }
    .as_str()
    .to_owned();
    let mut canonical = Vec::new();
    canonical_field(&mut canonical, &RETAINED_REQUEST_FORMAT.to_be_bytes());
    canonical_field(&mut canonical, fingerprint.as_bytes());
    canonical_field(&mut canonical, schema.as_bytes());
    (fingerprint, schema, canonical)
}

type SchemaObject = (String, String, String, String);

fn expected_schema_objects(
    version: JournalVersion,
) -> Result<&'static [SchemaObject], TransactionStoreError> {
    // Only the compiled schema is retained. Each caller still reads and checks
    // its live database, identity, durability settings and authenticated rows.
    static V1: OnceLock<Result<Vec<SchemaObject>, TransactionStoreError>> = OnceLock::new();
    static V2: OnceLock<Result<Vec<SchemaObject>, TransactionStoreError>> = OnceLock::new();
    let expected = match version {
        JournalVersion::RowAuthentication => &V1,
        JournalVersion::InventoryAuthentication => &V2,
    };
    expected
        .get_or_init(|| {
            let reference = Connection::open_in_memory().map_err(sqlite)?;
            reference.execute_batch(SCHEMA).map_err(sqlite)?;
            if version == JournalVersion::InventoryAuthentication {
                reference.execute_batch(INVENTORY_SCHEMA).map_err(sqlite)?;
            }
            schema_objects(&reference)
        })
        .as_ref()
        .map(Vec::as_slice)
        .map_err(Clone::clone)
}

fn schema_objects(connection: &Connection) -> Result<Vec<SchemaObject>, TransactionStoreError> {
    let mut statement = connection
        .prepare_cached("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name LIMIT 5")
        .map_err(sqlite)?;
    let rows = statement
        .query_map([], |row| {
            for index in 0..4 {
                if row.get_ref(index)?.as_bytes()?.len() > 16384 {
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(sqlite)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(sqlite)
}

fn validate_identity(
    connection: &Connection,
    key: &SqliteIntegrityKey,
) -> Result<JournalVersion, TransactionStoreError> {
    let application: i64 = connection
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(sqlite)?;
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(sqlite)?;
    let version = JournalVersion::read(version)?;
    if schema_objects(connection)?.as_slice() != expected_schema_objects(version)? {
        return Err(corrupt());
    }
    let synchronous: i64 = connection
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .map_err(sqlite)?;
    let trusted: i64 = connection
        .pragma_query_value(None, "trusted_schema", |r| r.get(0))
        .map_err(sqlite)?;
    let pages: i64 = connection
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .map_err(sqlite)?;
    let page_size: i64 = connection
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .map_err(sqlite)?;
    let max_pages: i64 = connection
        .pragma_query_value(None, "max_page_count", |r| r.get(0))
        .map_err(sqlite)?;
    let mode: String = connection
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .map_err(sqlite)?;
    if application != APPLICATION_ID
        || synchronous != 2
        || trusted != 0
        || pages > MAX_PAGES
        || page_size > 4096
        || max_pages != MAX_PAGES
        || mode != "wal"
    {
        return Err(corrupt());
    }
    let identities: i64 = connection
        .prepare_cached("SELECT count(*) FROM request_journal_identity")
        .map_err(sqlite)?
        .query_row([], |r| r.get(0))
        .map_err(sqlite)?;
    if identities != 1 {
        return Err(corrupt());
    }
    let (expected_fingerprint, expected_schema, canonical) = identity_material(key, version);
    let valid = connection.prepare_cached("SELECT format,integrity_fingerprint,schema_digest,integrity_tag FROM request_journal_identity WHERE singleton=1",
            )
            .map_err(sqlite)?
            .query_row(
                [], |r| {
        Ok(r.get::<_, i64>(0)? == 1
            && r.get_ref(1)?.as_str()? == expected_fingerprint
            && r.get_ref(2)?.as_str()? == expected_schema
            && key.verify(IDENTITY_DOMAIN, &canonical, r.get_ref(3)?.as_blob()?))
    }).map_err(sqlite)?;
    let count: i64 = connection
        .prepare_cached("SELECT count(*) FROM retained_requests")
        .map_err(sqlite)?
        .query_row([], |r| r.get(0))
        .map_err(sqlite)?;
    if !valid || count > MAX_REQUESTS {
        return Err(corrupt());
    }
    Ok(version)
}

/// Hash the ordered, fixed-width row authenticators. Each binds the exact
/// principal, request and payload. Reading only tags bounds append work even
/// when retained envelopes are large. Consumers still authenticate all rows.
fn row_set_digest(connection: &Connection) -> Result<[u8; 32], TransactionStoreError> {
    let mut hash = Sha256::new();
    let mut statement = connection
        .prepare_cached("SELECT CASE WHEN length(integrity_tag)=32 THEN integrity_tag END FROM retained_requests INDEXED BY retained_request_inventory_tags ORDER BY principal,request_id LIMIT 4097")
        .map_err(sqlite)?;
    let mut rows = statement.query([]).map_err(sqlite)?;
    let mut count = 0;
    while let Some(row) = rows.next().map_err(sqlite)? {
        count += 1;
        let tag = row
            .get_ref(0)
            .map_err(|_| corrupt())?
            .as_blob()
            .map_err(|_| corrupt())?;
        if count > MAX_REQUESTS || tag.len() != 32 {
            return Err(corrupt());
        }
        hash.update(tag);
    }
    Ok(hash.finalize().into())
}

fn require_inventory_seal(
    connection: &Connection,
    key: &SqliteIntegrityKey,
) -> Result<(), TransactionStoreError> {
    validate_inventory_seal(connection, key, &row_set_digest(connection)?)
}

fn validate_inventory_seal(
    connection: &Connection,
    key: &SqliteIntegrityKey,
    digest: &[u8; 32],
) -> Result<(), TransactionStoreError> {
    let valid = connection
        .prepare_cached("SELECT CASE WHEN length(integrity_tag)=32 THEN integrity_tag END FROM request_inventory_seal WHERE singleton=1 AND (SELECT count(*) FROM request_inventory_seal)=1")
        .map_err(sqlite)?
        .query_row([], |row| {
            Ok(key.verify(INVENTORY_DOMAIN, digest, row.get_ref(0)?.as_blob()?))
        })
        .map_err(|_| corrupt())?;
    if !valid {
        return Err(corrupt());
    }
    Ok(())
}

fn record_material(record: &RetainedRequest) -> Vec<u8> {
    let mut canonical = Vec::new();
    canonical_field(&mut canonical, &RETAINED_REQUEST_FORMAT.to_be_bytes());
    canonical_field(&mut canonical, record.principal().as_str().as_bytes());
    canonical_field(&mut canonical, record.request_id().as_str().as_bytes());
    canonical_field(&mut canonical, record.digest().as_str().as_bytes());
    canonical_field(&mut canonical, record.canonical());
    canonical
}

fn load_record(
    connection: &Connection,
    key: &SqliteIntegrityKey,
    principal: &PrincipalId,
    request_id: &RequestId,
) -> Result<Option<RetainedRequest>, TransactionStoreError> {
    connection.prepare_cached("SELECT format,CASE WHEN length(canonical) BETWEEN 1 AND 262144 THEN canonical ELSE NULL END,CASE WHEN length(CAST(request_digest AS BLOB))=71 THEN request_digest ELSE NULL END,CASE WHEN length(integrity_tag)=32 THEN integrity_tag ELSE NULL END FROM retained_requests WHERE principal=?1 AND request_id=?2").map_err(|_| corrupt())?.query_row(
        params![principal.as_str(), request_id.as_str()],
        |row| decode_record(row, 0, key, principal.clone(), request_id.clone()),
    ).optional().map_err(|_| corrupt())
}

fn decode_record(
    row: &rusqlite::Row<'_>,
    start: usize,
    key: &SqliteIntegrityKey,
    principal: PrincipalId,
    request: RequestId,
) -> rusqlite::Result<RetainedRequest> {
    let bytes = row.get_ref(start + 1)?.as_blob()?;
    let digest = row.get_ref(start + 2)?.as_str()?;
    let tag = row.get_ref(start + 3)?.as_blob()?;
    if row.get::<_, i64>(start)? != i64::from(RETAINED_REQUEST_FORMAT)
        || bytes.is_empty()
        || bytes.len() > linura_transaction::MAX_RETAINED_REQUEST_BYTES
        || digest.len() != 71
        || tag.len() != 32
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let record = RetainedRequest::new(principal, request, bytes.to_vec())
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    if record.digest().as_str() != digest
        || !key.verify(RECORD_DOMAIN, &record_material(&record), tag)
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(record)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadScopeState {
    Idle,
    Checking,
    Active { changes: u64 },
    Poisoned,
}

impl SqliteApprovedRequestJournal {
    fn require_checked_snapshot(&self) -> Result<(), TransactionStoreError> {
        if matches!(self.read_scope.get(), ReadScopeState::Active { changes }
            if !self.connection.is_autocommit() && changes == self.connection.total_changes())
        {
            Ok(())
        } else {
            self.read_scope.set(ReadScopeState::Poisoned);
            Err(corrupt())
        }
    }
}

struct CheckedRead<'a> {
    journal: &'a SqliteApprovedRequestJournal,
}
impl Debug for CheckedRead<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckedRequestHistoryRead")
    }
}
impl ApprovedRequestReadScope for CheckedRead<'_> {}
impl Drop for CheckedRead<'_> {
    fn drop(&mut self) {
        let unchanged = self.journal.read_scope.get() == ReadScopeState::Checking
            || self.journal.require_checked_snapshot().is_ok();
        let rolled_back = self.journal.connection.execute_batch("ROLLBACK").is_ok();
        if rolled_back && unchanged {
            self.journal.read_scope.set(ReadScopeState::Idle);
        } else {
            self.journal.read_scope.set(ReadScopeState::Poisoned);
        }
    }
}

fn check_history(
    connection: &Connection,
    key: &SqliteIntegrityKey,
    version: JournalVersion,
) -> Result<(), TransactionStoreError> {
    let check: String = connection
        .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))
        .map_err(sqlite)?;
    if check != "ok" {
        return Err(corrupt());
    }
    // Scan every row once inside the checked snapshot. For a sealed journal,
    // hash the exact same tags that the row decoder verified. This avoids a
    // second history traversal or a query for every individual row.
    let sealed = version == JournalVersion::InventoryAuthentication;
    let mut hash = Sha256::new();
    let mut statement = connection
        .prepare_cached("SELECT principal,request_id,format,CASE WHEN length(canonical) BETWEEN 1 AND 262144 THEN canonical ELSE NULL END,CASE WHEN length(CAST(request_digest AS BLOB))=71 THEN request_digest ELSE NULL END,CASE WHEN length(integrity_tag)=32 THEN integrity_tag ELSE NULL END FROM retained_requests ORDER BY principal,request_id LIMIT 4097")
        .map_err(sqlite)?;
    let mut rows = statement.query([]).map_err(sqlite)?;
    let mut count = 0;
    while let Some(row) = rows.next().map_err(sqlite)? {
        count += 1;
        let principal = row
            .get_ref(0)
            .map_err(|_| corrupt())?
            .as_str()
            .map_err(|_| corrupt())?;
        let request = row
            .get_ref(1)
            .map_err(|_| corrupt())?
            .as_str()
            .map_err(|_| corrupt())?;
        if count > MAX_REQUESTS || principal.len() > 256 || request.len() > 256 {
            return Err(corrupt());
        }
        let principal = PrincipalId::new(principal).map_err(|_| corrupt())?;
        let request = RequestId::new(request).map_err(|_| corrupt())?;
        decode_record(row, 2, key, principal, request).map_err(|_| corrupt())?;
        if sealed {
            hash.update(
                row.get_ref(5)
                    .map_err(|_| corrupt())?
                    .as_blob()
                    .map_err(|_| corrupt())?,
            );
        }
    }
    if sealed {
        validate_inventory_seal(connection, key, &hash.finalize().into())?;
    }
    Ok(())
}

fn inventory(
    connection: &Connection,
    key: &SqliteIntegrityKey,
    max_records: usize,
    max_bytes: usize,
) -> Result<Vec<RetainedRequest>, TransactionStoreError> {
    // Select only bounded identities and sizes first. Do not allocate payloads
    // before enforcing the complete count and aggregate byte budget. The extra
    // row detects exhaustion; returning a truncated inventory is forbidden.
    let mut statement = connection
        .prepare_cached("SELECT principal,request_id,length(canonical) FROM retained_requests ORDER BY principal,request_id LIMIT ?1")
        .map_err(sqlite)?;
    let limit = max_records
        .checked_add(1)
        .and_then(|n| i64::try_from(n).ok())
        .ok_or(TransactionStoreError::CapacityExceeded)?;
    let mut rows = statement.query([limit]).map_err(sqlite)?;
    let mut identities = Vec::new();
    let mut total = 0usize;
    while let Some(row) = rows.next().map_err(sqlite)? {
        if identities.len() == max_records {
            return Err(TransactionStoreError::CapacityExceeded);
        }
        let principal = row
            .get_ref(0)
            .map_err(|_| corrupt())?
            .as_str()
            .map_err(|_| corrupt())?;
        let request = row
            .get_ref(1)
            .map_err(|_| corrupt())?
            .as_str()
            .map_err(|_| corrupt())?;
        let bytes: i64 = row.get(2).map_err(|_| corrupt())?;
        if principal.len() > 256 || request.len() > 256 || bytes <= 0 {
            return Err(corrupt());
        }
        let bytes = usize::try_from(bytes).map_err(|_| corrupt())?;
        if bytes > linura_transaction::MAX_RETAINED_REQUEST_BYTES {
            return Err(corrupt());
        }
        total = total
            .checked_add(bytes)
            .ok_or(TransactionStoreError::CapacityExceeded)?;
        if total > max_bytes {
            return Err(TransactionStoreError::CapacityExceeded);
        }
        identities.push((
            PrincipalId::new(principal).map_err(|_| corrupt())?,
            RequestId::new(request).map_err(|_| corrupt())?,
        ));
    }
    let check: String = connection
        .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))
        .map_err(sqlite)?;
    if check != "ok" {
        return Err(corrupt());
    }
    require_inventory_seal(connection, key)?;
    identities
        .iter()
        .map(|(principal, request)| {
            load_record(connection, key, principal, request).and_then(|r| r.ok_or_else(corrupt))
        })
        .collect()
}

impl ApprovedRequestJournal for SqliteApprovedRequestJournal {
    fn retained_inventory(
        &self,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Vec<RetainedRequest>, TransactionStoreError> {
        if !(1..=MAX_RETAINED_INVENTORY_RECORDS).contains(&max_records)
            || !(1..=MAX_RETAINED_INVENTORY_BYTES).contains(&max_bytes)
        {
            return Err(TransactionStoreError::CapacityExceeded);
        }
        match self.read_scope.get() {
            ReadScopeState::Poisoned | ReadScopeState::Checking => Err(corrupt()),
            ReadScopeState::Active { .. } => {
                self.require_checked_snapshot()?;
                let result =
                    validate_identity(&self.connection, &self.integrity_key).and_then(|version| {
                        if version != JournalVersion::InventoryAuthentication {
                            return Err(TransactionStoreError::AuthorityRejected);
                        }
                        inventory(
                            &self.connection,
                            &self.integrity_key,
                            max_records,
                            max_bytes,
                        )
                    });
                // A caller's small budget does not corrupt storage. Authenticity
                // or snapshot failures permanently poison this held scope.
                if result.as_ref().is_err_and(|e| {
                    !matches!(
                        e,
                        TransactionStoreError::CapacityExceeded
                            | TransactionStoreError::AuthorityRejected
                    )
                }) {
                    self.read_scope.set(ReadScopeState::Poisoned);
                }
                result
            }
            ReadScopeState::Idle => {
                let transaction = self.connection.unchecked_transaction().map_err(sqlite)?;
                if validate_identity(&transaction, &self.integrity_key)?
                    != JournalVersion::InventoryAuthentication
                {
                    return Err(TransactionStoreError::AuthorityRejected);
                }
                // Authentication, count/size checks and payload reads all use
                // this same SQLite snapshot, including unrelated namespaces.
                inventory(&transaction, &self.integrity_key, max_records, max_bytes)
            }
        }
    }
    fn checked_read_scope(
        &self,
    ) -> Result<Box<dyn ApprovedRequestReadScope + '_>, TransactionStoreError> {
        if self.read_scope.get() != ReadScopeState::Idle || !self.connection.is_autocommit() {
            return Err(corrupt());
        }
        self.connection
            .execute_batch("BEGIN DEFERRED")
            .map_err(sqlite)?;
        self.read_scope.set(ReadScopeState::Checking);
        let scope = CheckedRead { journal: self };
        let version = validate_identity(&self.connection, &self.integrity_key)?;
        check_history(&self.connection, &self.integrity_key, version)?;
        self.read_scope.set(ReadScopeState::Active {
            changes: self.connection.total_changes(),
        });
        Ok(Box::new(scope))
    }
    fn retain(&mut self, request: &RetainedRequest) -> Result<(), TransactionStoreError> {
        if self.read_scope.get() != ReadScopeState::Idle {
            return Err(corrupt());
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite)?;
        let version = validate_identity(&transaction, &self.integrity_key)?;
        if version == JournalVersion::InventoryAuthentication {
            require_inventory_seal(&transaction, &self.integrity_key)?;
        }
        if let Some(existing) = load_record(
            &transaction,
            &self.integrity_key,
            request.principal(),
            request.request_id(),
        )? {
            if &existing != request {
                return Err(TransactionStoreError::IdempotencyConflict);
            }
        } else {
            let count: i64 = transaction
                .prepare_cached("SELECT count(*) FROM retained_requests")
                .map_err(sqlite)?
                .query_row([], |r| r.get(0))
                .map_err(sqlite)?;
            if count >= MAX_REQUESTS {
                return Err(TransactionStoreError::CapacityExceeded);
            }
            let tag = self
                .integrity_key
                .tag(RECORD_DOMAIN, &record_material(request))?;
            transaction
                .execute(
                    "INSERT INTO retained_requests VALUES (?1,?2,1,?3,?4,?5)",
                    params![
                        request.principal().as_str(),
                        request.request_id().as_str(),
                        request.canonical(),
                        request.digest().as_str(),
                        tag.as_slice()
                    ],
                )
                .map_err(sqlite)?;
            if version == JournalVersion::InventoryAuthentication {
                let digest = row_set_digest(&transaction)?;
                let tag = self.integrity_key.tag(INVENTORY_DOMAIN, &digest)?;
                if transaction
                    .execute(
                        "UPDATE request_inventory_seal SET integrity_tag=?1 WHERE singleton=1",
                        [tag.as_slice()],
                    )
                    .map_err(sqlite)?
                    != 1
                {
                    return Err(corrupt());
                }
            }
        }
        transaction.commit().map_err(sqlite)
    }

    fn load(
        &self,
        principal: &PrincipalId,
        request_id: &RequestId,
    ) -> Result<RetainedRequest, TransactionStoreError> {
        match self.read_scope.get() {
            ReadScopeState::Poisoned | ReadScopeState::Checking => return Err(corrupt()),
            ReadScopeState::Active { .. } => {
                self.require_checked_snapshot()?;
                let result =
                    load_record(&self.connection, &self.integrity_key, principal, request_id)
                        .and_then(|record| record.ok_or(TransactionStoreError::NotFound));
                if result
                    .as_ref()
                    .is_err_and(|e| *e != TransactionStoreError::NotFound)
                {
                    self.read_scope.set(ReadScopeState::Poisoned);
                }
                return result;
            }
            ReadScopeState::Idle => (),
        }
        let transaction = self.connection.unchecked_transaction().map_err(sqlite)?;
        validate_identity(&transaction, &self.integrity_key)?;
        load_record(&transaction, &self.integrity_key, principal, request_id)?
            .ok_or(TransactionStoreError::NotFound)
    }

    fn integrity_check(&self) -> Result<(), TransactionStoreError> {
        match self.read_scope.get() {
            ReadScopeState::Poisoned | ReadScopeState::Checking => return Err(corrupt()),
            ReadScopeState::Active { .. } => {
                self.require_checked_snapshot()?;
                // Entry already authenticated EVERY row of this held SQLite
                // snapshot. No writer or provider is exposed by the scope.
                // Recheck connection-local identity/durability settings, but
                // do not rescan the same immutable history for each parent.
                let result = validate_identity(&self.connection, &self.integrity_key).map(|_| ());
                if result.is_err() {
                    self.read_scope.set(ReadScopeState::Poisoned);
                }
                return result;
            }
            ReadScopeState::Idle => (),
        }
        let transaction = self.connection.unchecked_transaction().map_err(sqlite)?;
        let version = validate_identity(&transaction, &self.integrity_key)?;
        check_history(&transaction, &self.integrity_key, version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    pub(super) struct Database {
        root: PathBuf,
        path: PathBuf,
    }

    impl Database {
        pub(super) fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "linura-approved-request-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap_or_else(|e| unreachable!("{e}"));
            let path = root.join("requests.sqlite3");
            Self { root, path }
        }
        pub(super) fn open(&self) -> SqliteApprovedRequestJournal {
            SqliteApprovedRequestJournal::open(&self.path, key(0x61))
                .unwrap_or_else(|e| unreachable!("{e}"))
        }
    }

    impl Drop for Database {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn key(byte: u8) -> SqliteIntegrityKey {
        SqliteIntegrityKey::new(vec![byte; 32]).unwrap_or_else(|e| unreachable!("{e}"))
    }

    pub(super) fn record(principal: &str, request: &str, bytes: &[u8]) -> RetainedRequest {
        RetainedRequest::new(
            PrincipalId::new(principal).unwrap_or_else(|e| unreachable!("{e}")),
            RequestId::new(request).unwrap_or_else(|e| unreachable!("{e}")),
            bytes.to_vec(),
        )
        .unwrap_or_else(|e| unreachable!("{e}"))
    }

    #[test]
    fn cold_start_refuses_and_preserves_a_corrupt_header_or_torn_page() {
        for torn in [false, true] {
            let database = Database::new();
            drop(database.open());
            let mut damaged = fs::read(&database.path).unwrap_or_else(|e| unreachable!("{e}"));
            assert!(damaged.starts_with(b"SQLite format 3\0"));
            if torn {
                damaged.truncate(512);
            } else {
                damaged[..16].copy_from_slice(b"LNS21-BAD-SQLITE");
            }
            fs::write(&database.path, &damaged).unwrap_or_else(|e| unreachable!("{e}"));
            let failure = SqliteApprovedRequestJournal::open(&database.path, key(0x61))
                .err()
                .unwrap_or_else(|| unreachable!("damaged storage must refuse cold startup"));
            assert!(matches!(
                failure.to_string().as_str(),
                "durable transaction storage failure: file is not a database"
                    | "durable transaction storage failure: database disk image is malformed"
            ));
            assert_eq!(
                fs::read(&database.path).unwrap_or_else(|e| unreachable!("{e}")),
                damaged
            );
        }
    }

    #[test]
    fn restart_retains_exact_material_without_granting_authority() {
        let database = Database::new();
        let request = record(
            "unix:uid:1000",
            "request:s17:a",
            b"structured request, not approval",
        );
        {
            let mut journal = database.open();
            assert!(journal.retain(&request).is_ok());
            assert!(journal.retain(&request).is_ok());
        }
        let journal = database.open();
        assert_eq!(
            journal.load(request.principal(), request.request_id()),
            Ok(request)
        );
        assert!(journal.integrity_check().is_ok());
    }

    #[test]
    fn complete_inventory_includes_all_principals_orphans_and_unknown_purposes() {
        let database = Database::new();
        let mut journal = database.open();
        let records = [
            record(
                "unix:uid:1001",
                "request:v010:display-unknown:claim",
                b"unknown retained comparison",
            ),
            record(
                "unix:uid:1000",
                "request:v010:display-layout:orphan",
                b"proposal without a prepared transaction",
            ),
            record(
                "unix:uid:1001",
                "request:v010:display-layout:orphan",
                b"different principal and bytes",
            ),
            record(
                "unix:uid:1000",
                "request:unrelated:owner",
                b"external shared reference",
            ),
        ];
        for request in &records {
            assert!(journal.retain(request).is_ok());
        }
        let mut expected = records.to_vec();
        expected
            .sort_by(|a, b| (a.principal(), a.request_id()).cmp(&(b.principal(), b.request_id())));
        let bytes = records.iter().map(|r| r.canonical().len()).sum();
        assert_eq!(journal.retained_inventory(4, bytes), Ok(expected.clone()));
        assert_eq!(
            journal.retained_inventory(3, bytes),
            Err(TransactionStoreError::CapacityExceeded)
        );
        assert_eq!(
            journal.retained_inventory(4, bytes - 1),
            Err(TransactionStoreError::CapacityExceeded)
        );
        drop(journal);
        assert_eq!(database.open().retained_inventory(4, bytes), Ok(expected));
    }

    #[test]
    fn inventory_budget_exhaustion_is_never_an_empty_or_partial_answer() {
        let database = Database::new();
        let mut journal = database.open();
        assert_eq!(journal.retained_inventory(1, 1), Ok(vec![]));
        let request = record(
            "unix:uid:1000",
            "request:retained:owner",
            b"bounded opaque comparison",
        );
        assert!(journal.retain(&request).is_ok());
        for (count, bytes) in [
            (0, 1),
            (1, 0),
            (usize::MAX, 1),
            (1, usize::MAX),
            (MAX_RETAINED_INVENTORY_RECORDS + 1, 1),
            (1, MAX_RETAINED_INVENTORY_BYTES + 1),
            (1, request.canonical().len() - 1),
        ] {
            assert_eq!(
                journal.retained_inventory(count, bytes),
                Err(TransactionStoreError::CapacityExceeded)
            );
        }
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            journal.retained_inventory(1, 1),
            Err(TransactionStoreError::CapacityExceeded)
        );
        assert_eq!(
            journal.retained_inventory(1, request.canonical().len()),
            Ok(vec![request.clone()])
        );
        drop(scope);
        assert_eq!(
            journal.retained_inventory(1, request.canonical().len()),
            Ok(vec![request])
        );
    }

    #[test]
    fn inventory_holds_one_checked_snapshot_and_observes_later_claims_after_drop() {
        let database = Database::new();
        let mut journal = database.open();
        let first = record(
            "unix:uid:1000",
            "request:owner:a",
            b"first historical reference",
        );
        let second = record(
            "unix:uid:1001",
            "request:owner:b",
            b"concurrent historical reference",
        );
        assert!(journal.retain(&first).is_ok());
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let mut other = database.open();
        assert!(other.retain(&second).is_ok());
        assert_eq!(journal.retained_inventory(2, 1024), Ok(vec![first.clone()]));
        drop(scope);
        assert_eq!(journal.retained_inventory(2, 1024), Ok(vec![first, second]));
    }

    #[test]
    fn unrelated_corruption_schema_and_snapshot_drift_refuse_inventory() {
        for sql in [
            "UPDATE retained_requests SET integrity_tag=zeroblob(32) WHERE request_id='request:unrelated:owner'",
            "CREATE TABLE unknown_reference(value BLOB)",
            "UPDATE request_journal_identity SET integrity_tag=zeroblob(32)",
            "PRAGMA synchronous=OFF",
        ] {
            let database = Database::new();
            let mut journal = database.open();
            for request in [
                record(
                    "unix:uid:1000",
                    "request:v010:display-layout:old",
                    b"display history",
                ),
                record(
                    "unix:uid:1001",
                    "request:unrelated:owner",
                    b"unselected shared owner",
                ),
            ] {
                assert!(journal.retain(&request).is_ok());
            }
            assert!(journal.retained_inventory(2, 1024).is_ok());
            journal
                .connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(journal.retained_inventory(2, 1024).is_err());
        }
        let database = Database::new();
        let mut journal = database.open();
        let request = record("unix:uid:1000", "request:owner:a", b"unchanged comparison");
        assert!(journal.retain(&request).is_ok());
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        journal
            .connection
            .execute_batch("UPDATE retained_requests SET canonical=x'00'")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(journal.retained_inventory(1, 1024).is_err());
        drop(scope);
        assert!(journal.retained_inventory(1, 1024).is_err());
    }

    #[test]
    fn principal_namespaces_do_not_alias_and_identity_reuse_is_not_an_update() {
        let database = Database::new();
        let mut journal = database.open();
        let original = record("unix:uid:1000", "request:s17:a", b"lock");
        let replaced = record("unix:uid:1000", "request:s17:a", b"unlock");
        let other = record("unix:uid:1001", "request:s17:a", b"different owner");
        assert!(journal.retain(&original).is_ok());
        assert_eq!(
            journal.retain(&replaced),
            Err(TransactionStoreError::IdempotencyConflict)
        );
        assert_eq!(
            journal.load(other.principal(), other.request_id()),
            Err(TransactionStoreError::NotFound)
        );
        assert!(journal.retain(&other).is_ok());
        assert_eq!(
            journal.load(original.principal(), original.request_id()),
            Ok(original)
        );
        assert_eq!(
            journal.load(other.principal(), other.request_id()),
            Ok(other)
        );
    }

    #[test]
    fn wrong_key_and_unknown_schema_are_rejected_not_reinitialized() {
        let database = Database::new();
        drop(database.open());
        assert!(SqliteApprovedRequestJournal::open(&database.path, key(0x62)).is_err());
        // Relabeling the schema as an older supported version or an unknown
        // future version must never reopen it as a new/legacy journal.
        for version in [1, 3] {
            let raw = Connection::open(&database.path).unwrap_or_else(|e| unreachable!("{e}"));
            raw.pragma_update(None, "user_version", version)
                .unwrap_or_else(|e| unreachable!("{e}"));
            drop(raw);
            assert!(SqliteApprovedRequestJournal::open(&database.path, key(0x61)).is_err());
        }
    }

    #[test]
    fn unidentified_existing_database_is_preserved() {
        let database = Database::new();
        let raw = Connection::open(&database.path).unwrap_or_else(|e| unreachable!("{e}"));
        raw.execute_batch(
            "CREATE TABLE foreign_data(value TEXT); INSERT INTO foreign_data VALUES ('preserve');",
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(SqliteApprovedRequestJournal::open(&database.path, key(0x61)).is_err());
        let value: String = raw
            .query_row("SELECT value FROM foreign_data", [], |r| r.get(0))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(value, "preserve");
    }

    #[test]
    fn every_record_field_is_authenticated_and_missing_rows_are_not_success() {
        for sql in [
            "UPDATE retained_requests SET canonical=x'756e6c6f636b'",
            "UPDATE retained_requests SET request_digest='sha256:0000000000000000000000000000000000000000000000000000000000000000'",
            "UPDATE retained_requests SET principal='unix:uid:1001'",
            "UPDATE retained_requests SET request_id='request:s17:b'",
            "UPDATE retained_requests SET integrity_tag=zeroblob(32)",
            "DELETE FROM retained_requests",
        ] {
            let database = Database::new();
            let mut journal = database.open();
            let request = record("unix:uid:1000", "request:s17:a", b"lock");
            assert!(journal.retain(&request).is_ok());
            journal
                .connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(
                journal
                    .load(request.principal(), request.request_id())
                    .is_err()
            );
            assert!(journal.integrity_check().is_err());
        }
    }

    #[test]
    fn missing_unrelated_reference_invalidates_inventory_and_cannot_be_sealed_by_append() {
        let database = Database::new();
        let mut journal = database.open();
        let retained = record("unix:uid:1000", "request:owner:a", b"first record");
        let shared = record("unix:uid:1001", "request:owner:b", b"shared reference");
        let next = record("unix:uid:1002", "request:owner:c", b"new reference");
        assert!(journal.retain(&retained).is_ok());
        assert!(journal.retain(&shared).is_ok());
        assert!(journal.retained_inventory(3, 1024).is_ok());
        journal
            .connection
            .execute(
                "DELETE FROM retained_requests WHERE principal=?1 AND request_id=?2",
                [shared.principal().as_str(), shared.request_id().as_str()],
            )
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(journal.retained_inventory(3, 1024).is_err());
        assert!(journal.checked_read_scope().is_err());
        assert!(journal.retain(&next).is_err());
        assert!(SqliteApprovedRequestJournal::open(&database.path, key(0x61)).is_err());
    }

    #[test]
    fn failed_seal_update_rolls_back_the_appended_row() {
        let database = Database::new();
        let mut journal = database.open();
        let first = record("unix:uid:1000", "request:owner:a", b"existing");
        let next = record("unix:uid:1001", "request:owner:b", b"pending");
        assert!(journal.retain(&first).is_ok());
        journal
            .connection
            .execute_batch(
                "CREATE TEMP TRIGGER fail_seal BEFORE UPDATE ON request_inventory_seal
             BEGIN SELECT RAISE(ABORT, 'fixture publication failure'); END;",
            )
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(journal.retain(&next).is_err());
        drop(journal);
        let mut reopened = database.open();
        assert_eq!(
            reopened.retained_inventory(2, 1024),
            Ok(vec![first.clone()])
        );
        assert!(reopened.retain(&next).is_ok());
        assert_eq!(
            database.open().retained_inventory(2, 1024),
            Ok(vec![first, next])
        );
    }

    #[test]
    fn legacy_history_remains_readable_without_certifying_its_completeness() {
        let database = Database::new();
        let legacy = Connection::open(&database.path).unwrap_or_else(|e| unreachable!("{e}"));
        legacy
            .execute_batch(SCHEMA)
            .unwrap_or_else(|e| unreachable!("{e}"));
        legacy
            .pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap_or_else(|e| unreachable!("{e}"));
        legacy
            .pragma_update(None, "user_version", 1)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let key = key(0x61);
        let (fingerprint, schema, canonical) =
            identity_material(&key, JournalVersion::RowAuthentication);
        let tag = key
            .tag(IDENTITY_DOMAIN, &canonical)
            .unwrap_or_else(|e| unreachable!("{e}"));
        legacy
            .execute(
                "INSERT INTO request_journal_identity VALUES (1,1,?1,?2,?3)",
                params![fingerprint, schema, tag.as_slice()],
            )
            .unwrap_or_else(|e| unreachable!("{e}"));
        drop(legacy);
        let mut journal = database.open();
        let old = record(
            "unix:uid:1000",
            "request:owner:a",
            b"authentic historical record",
        );
        assert!(journal.retain(&old).is_ok());
        let refused = Err(TransactionStoreError::AuthorityRejected);
        assert_eq!(journal.retained_inventory(2, 1024), refused);
        let checked = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(journal.retained_inventory(2, 1024), refused);
        assert_eq!(
            journal.load(old.principal(), old.request_id()),
            Ok(old.clone())
        );
        drop(checked);
        assert_eq!(
            database.open().load(old.principal(), old.request_id()),
            Ok(old)
        );
    }

    #[test]
    fn independent_journals_revalidate_live_state_after_reference_is_warm() {
        let good_database = Database::new();
        let mut good = good_database.open();
        let request = record("unix:uid:1000", "request:s17:a", b"lock");
        assert!(good.retain(&request).is_ok());
        for sql in [
            "CREATE TABLE foreign_schema(value BLOB)",
            "UPDATE request_journal_identity SET integrity_tag=zeroblob(32)",
            "UPDATE retained_requests SET integrity_tag=zeroblob(32)",
            "PRAGMA synchronous=OFF",
        ] {
            let bad_database = Database::new();
            let mut bad = bad_database.open();
            assert!(bad.retain(&request).is_ok());
            assert!(bad.integrity_check().is_ok());
            bad.connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(bad.integrity_check().is_err());
            assert!(bad.load(request.principal(), request.request_id()).is_err());
            assert!(good.integrity_check().is_ok());
            assert_eq!(
                good.load(request.principal(), request.request_id()),
                Ok(request.clone())
            );
        }
    }

    #[test]
    fn extra_triggers_views_or_tables_fail_closed_before_writing() {
        for sql in [
            "CREATE TRIGGER malicious AFTER INSERT ON retained_requests BEGIN DELETE FROM retained_requests; END;",
            "CREATE VIEW alias AS SELECT * FROM retained_requests;",
            "CREATE TABLE another(value BLOB);",
        ] {
            let database = Database::new();
            let mut journal = database.open();
            journal
                .connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(
                journal
                    .retain(&record("unix:uid:1000", "request:s17:a", b"lock"))
                    .is_err()
            );
            assert!(journal.integrity_check().is_err());
        }
    }

    #[test]
    fn authenticated_identity_and_durability_settings_are_revalidated() {
        for sql in [
            "UPDATE request_journal_identity SET integrity_tag=zeroblob(32)",
            "DELETE FROM request_journal_identity",
            "PRAGMA synchronous=OFF",
            "PRAGMA trusted_schema=ON",
            "PRAGMA max_page_count=9000",
        ] {
            let database = Database::new();
            let mut journal = database.open();
            journal
                .connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(
                journal
                    .retain(&record("unix:uid:1000", "request:s17:a", b"lock"))
                    .is_err()
            );
        }
    }

    #[test]
    fn oversized_and_unsupported_material_is_bounded_before_copy() {
        let database = Database::new();
        let mut journal = database.open();
        let request = record("unix:uid:1000", "request:s17:a", b"lock");
        assert!(journal.retain(&request).is_ok());
        journal.connection.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE retained_requests SET canonical=zeroblob(262145);").unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            journal
                .load(request.principal(), request.request_id())
                .is_err()
        );
        assert!(journal.integrity_check().is_err());
    }

    #[test]
    fn capacity_failure_does_not_leave_a_partially_retained_request() {
        let database = Database::new();
        let mut journal = database.open();
        // Fill the actual production page budget, without lowering a guard or
        // confusing a rejected runtime setting with a failed SQLite write.
        let payload = vec![0x42; 256 * 1024];
        let mut failure = None;
        for index in 0..200 {
            let request = record("unix:uid:1000", &format!("request:s17:{index}"), &payload);
            if let Err(error) = journal.retain(&request) {
                // The existing persistence mapper classifies SQLITE_FULL as
                // CapacityExceeded, not a generic Storage diagnostic.
                assert_eq!(error, TransactionStoreError::CapacityExceeded);
                failure = Some(request);
                break;
            }
        }
        let request = failure.unwrap_or_else(|| unreachable!("expected SQLITE_FULL"));
        assert_eq!(
            journal.load(request.principal(), request.request_id()),
            Err(TransactionStoreError::NotFound)
        );
        assert!(journal.integrity_check().is_ok());
        drop(journal);
        assert_eq!(
            database
                .open()
                .load(request.principal(), request.request_id()),
            Err(TransactionStoreError::NotFound)
        );
    }

    #[test]
    fn sqlite_symlink_target_is_not_followed() {
        let database = Database::new();
        let target = database.root.join("target.sqlite3");
        let raw = Connection::open(&target).unwrap_or_else(|e| unreachable!("{e}"));
        raw.execute_batch("CREATE TABLE original(value TEXT);")
            .unwrap_or_else(|e| unreachable!("{e}"));
        std::os::unix::fs::symlink(&target, &database.path).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(SqliteApprovedRequestJournal::open(&database.path, key(0x61)).is_err());
    }
}

#[cfg(test)]
mod read_scope_tests {
    use super::tests::{Database, record};
    use super::*;

    #[test]
    fn checked_scope_is_coherent_and_a_new_scope_reloads_concurrent_commits() {
        let database = Database::new();
        let mut journal = database.open();
        let first = record(
            "unix:uid:1000",
            "request:scope:first",
            b"first immutable record",
        );
        let later = record(
            "unix:uid:1000",
            "request:scope:later",
            b"later immutable record",
        );
        assert!(journal.retain(&first).is_ok());
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            journal.load(first.principal(), first.request_id()),
            Ok(first.clone())
        );
        assert!(journal.checked_read_scope().is_err());
        assert!(journal.integrity_check().is_ok());
        let mut concurrent = database.open();
        assert!(concurrent.retain(&later).is_ok());
        assert_eq!(
            journal.load(later.principal(), later.request_id()),
            Err(TransactionStoreError::NotFound)
        );
        assert_eq!(
            journal.load(first.principal(), first.request_id()),
            Ok(first)
        );
        drop(scope);
        assert!(journal.connection.is_autocommit());
        let next = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            journal.load(later.principal(), later.request_id()),
            Ok(later)
        );
        drop(next);
        assert!(journal.integrity_check().is_ok());
    }

    #[test]
    fn scope_validates_all_rows_and_rechecks_live_identity_after_drop() {
        for fault in 0..3 {
            let database = Database::new();
            let mut journal = database.open();
            let first = record("unix:uid:1000", "request:scope:first", b"first");
            let other = record("unix:uid:1000", "request:scope:unselected", b"other");
            assert!(journal.retain(&first).is_ok());
            assert!(journal.retain(&other).is_ok());
            {
                let _scope = journal
                    .checked_read_scope()
                    .unwrap_or_else(|e| unreachable!("{e}"));
                assert_eq!(
                    journal.load(first.principal(), first.request_id()),
                    Ok(first)
                );
            }
            let sql = match fault {
                0 => {
                    "UPDATE retained_requests SET integrity_tag=zeroblob(32) WHERE request_id='request:scope:unselected'"
                }
                1 => "PRAGMA trusted_schema=ON",
                _ => "CREATE TABLE unexpected(value BLOB)",
            };
            journal
                .connection
                .execute_batch(sql)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(journal.checked_read_scope().is_err(), "fault {fault}");
            assert!(journal.connection.is_autocommit());
            assert!(journal.integrity_check().is_err());
        }
    }

    #[test]
    fn nested_checks_cannot_promote_concurrent_corruption_or_changed_settings() {
        let database = Database::new();
        let mut journal = database.open();
        let request = record("unix:uid:1000", "request:scope:validated", b"validated");
        let other = record("unix:uid:1000", "request:scope:other", b"unselected");
        assert!(journal.retain(&request).is_ok());
        assert!(journal.retain(&other).is_ok());
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let concurrent = database.open();
        concurrent
            .connection
            .execute_batch("UPDATE retained_requests SET integrity_tag=zeroblob(32) WHERE request_id='request:scope:other'")
            .unwrap_or_else(|e| unreachable!("{e}"));
        // The already authenticated snapshot is coherent, including its
        // unselected rows. A subsequent current scope must see the corruption.
        assert!(journal.integrity_check().is_ok());
        assert_eq!(
            journal.load(other.principal(), other.request_id()),
            Ok(other)
        );
        drop(scope);
        assert!(journal.checked_read_scope().is_err());

        let clean = Database::new();
        let mut journal = clean.open();
        assert!(journal.retain(&request).is_ok());
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        journal
            .connection
            .execute_batch("PRAGMA trusted_schema=ON")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(journal.integrity_check().is_err());
        assert!(
            journal
                .load(request.principal(), request.request_id())
                .is_err()
        );
        drop(scope);
        assert!(journal.retain(&request).is_err());
    }

    #[test]
    fn a_scoped_record_still_requires_its_mac_and_rollback_failure_poisons_the_lifetime() {
        for fault in 0..2 {
            let database = Database::new();
            let mut journal = database.open();
            let first = record("unix:uid:1000", "request:scope:first", b"first");
            assert!(journal.retain(&first).is_ok());
            let scope = journal
                .checked_read_scope()
                .unwrap_or_else(|e| unreachable!("{e}"));
            if fault == 0 {
                // Private test-only access to the underlying connection. No
                // public read scope exposes SQL or a writer handle.
                journal
                    .connection
                    .execute_batch("UPDATE retained_requests SET integrity_tag=zeroblob(32)")
                    .unwrap_or_else(|e| unreachable!("{e}"));
                assert!(journal.load(first.principal(), first.request_id()).is_err());
            } else {
                journal
                    .connection
                    .execute_batch("ROLLBACK")
                    .unwrap_or_else(|e| unreachable!("{e}"));
                assert!(journal.integrity_check().is_err());
            }
            drop(scope);
            assert!(journal.load(first.principal(), first.request_id()).is_err());
            assert!(journal.checked_read_scope().is_err());
            assert!(journal.retain(&first).is_err());
        }
    }

    #[test]
    fn forgetting_a_scope_cannot_reopen_writes_or_another_current_inspection() {
        let database = Database::new();
        let mut journal = database.open();
        let scope = journal
            .checked_read_scope()
            .unwrap_or_else(|e| unreachable!("{e}"));
        std::mem::forget(scope);
        assert!(
            journal
                .retain(&record("unix:uid:1000", "request:scope:orphan", b"data"))
                .is_err()
        );
        assert!(journal.checked_read_scope().is_err());
        assert!(journal.integrity_check().is_ok());
    }
}
