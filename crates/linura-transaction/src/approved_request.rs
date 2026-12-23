//! Restart-readable request material, never an approval or dispatch credential.

use std::fmt::{Debug, Formatter};

use linura_core::{PrincipalId, RequestId};
use sha2::{Digest, Sha256};

use crate::{ContentDigest, TransactionStoreError};

pub const MAX_RETAINED_REQUEST_BYTES: usize = 256 * 1024;
pub const RETAINED_REQUEST_FORMAT: u32 = 1;
pub const MAX_RETAINED_INVENTORY_RECORDS: usize = 4096;
pub const MAX_RETAINED_INVENTORY_BYTES: usize = 32 * 1024 * 1024;

/// Synchronous read lifetime only: no approval, execution or writer handle.
/// Implementations may hold an authenticated storage snapshot until drop.
/// The borrow prevents journal mutation; never retain this across a provider
/// or effect boundary. A new scope must fully revalidate current storage.
pub trait ApprovedRequestReadScope: Debug {}

#[derive(Debug)]
struct IndividuallyCheckedReads;
impl ApprovedRequestReadScope for IndividuallyCheckedReads {}

/// Opaque, bounded canonical structured request supplied by trusted Control.
/// The payload contains no reusable approval, executor handle or secret.
/// Persistence authenticates its principal/identity and bytes; only Control
/// interprets the format and joins it to a validated transaction recovery anchor.
#[derive(Clone, Eq, PartialEq)]
pub struct RetainedRequest {
    principal: PrincipalId,
    request_id: RequestId,
    canonical: Vec<u8>,
    digest: ContentDigest,
}

impl Debug for RetainedRequest {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RetainedRequest")
            .field("principal", &self.principal)
            .field("request_id", &self.request_id)
            .field("digest", &self.digest)
            .field("bytes", &self.canonical.len())
            .finish_non_exhaustive()
    }
}

impl RetainedRequest {
    pub fn new(
        principal: PrincipalId,
        request_id: RequestId,
        canonical: Vec<u8>,
    ) -> Result<Self, TransactionStoreError> {
        if canonical.is_empty() || canonical.len() > MAX_RETAINED_REQUEST_BYTES {
            return Err(TransactionStoreError::CapacityExceeded);
        }
        // Control's format already includes its length-framed domain. Do not
        // apply another digest domain or substitute a persistence-owned digest.
        let hash_hex = hex::encode(Sha256::digest(&canonical));
        let digest = ContentDigest::new(format!("sha256:{hash_hex}"))
            .map_err(|_| TransactionStoreError::AuthorityRejected)?;
        Ok(Self {
            principal,
            request_id,
            canonical,
            digest,
        })
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    #[must_use]
    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }
}

/// Write-once retention. Identical retries are idempotent; identity reuse with
/// different bytes is rejected. A successful retain precedes durable prepare.
/// An orphan record after a failed prepare grants no authority. Missing or
/// corrupt material on recovery fails closed and can never authorize replay.
pub trait ApprovedRequestJournal: Debug + Send {
    fn retain(&mut self, request: &RetainedRequest) -> Result<(), TransactionStoreError>;
    fn load(
        &self,
        principal: &PrincipalId,
        request_id: &RequestId,
    ) -> Result<RetainedRequest, TransactionStoreError>;
    fn integrity_check(&self) -> Result<(), TransactionStoreError>;

    /// All retained rows, across principals and purposes, in one authenticated
    /// read snapshot. Authenticate both each row and membership of the complete
    /// set. Include orphan proposals/claims and unknown namespaces;
    /// filtering only transactions would conceal references after failed
    /// preparation. Capacity exhaustion must return an error, never a prefix.
    ///
    /// These remain opaque historical bytes. Control must interpret the entire
    /// selected closure, join independently checked transaction/graph/native
    /// ownership and obtain fresh managed authorization before any retirement.
    /// A snapshot cannot prove current external state or authorize deletion.
    /// Backends without this mechanism explicitly refuse; absence is not empty.
    fn retained_inventory(
        &self,
        _max_records: usize,
        _max_bytes: usize,
    ) -> Result<Vec<RetainedRequest>, TransactionStoreError> {
        Err(TransactionStoreError::AuthorityRejected)
    }

    /// Validate all history before one synchronous group of authenticated
    /// loads. The default preserves individual load validation; an adapter may
    /// instead hold a checked read transaction, without caching record values.
    fn checked_read_scope(
        &self,
    ) -> Result<Box<dyn ApprovedRequestReadScope + '_>, TransactionStoreError> {
        self.integrity_check()?;
        Ok(Box::new(IndividuallyCheckedReads))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug)]
    struct WithoutInventory;
    impl ApprovedRequestJournal for WithoutInventory {
        fn retain(&mut self, _: &RetainedRequest) -> Result<(), TransactionStoreError> {
            Err(TransactionStoreError::AuthorityRejected)
        }
        fn load(
            &self,
            _: &PrincipalId,
            _: &RequestId,
        ) -> Result<RetainedRequest, TransactionStoreError> {
            Err(TransactionStoreError::NotFound)
        }
        fn integrity_check(&self) -> Result<(), TransactionStoreError> {
            Ok(())
        }
    }
    #[test]
    fn unavailable_inventory_is_not_an_empty_reference_set() {
        assert_eq!(
            WithoutInventory.retained_inventory(32, 16384),
            Err(TransactionStoreError::AuthorityRejected)
        );
    }
}
