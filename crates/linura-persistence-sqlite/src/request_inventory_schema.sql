CREATE TABLE request_inventory_seal (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    integrity_tag BLOB NOT NULL CHECK (length(integrity_tag) = 32)
) STRICT;
CREATE INDEX retained_request_inventory_tags
    ON retained_requests (principal, request_id, integrity_tag);
