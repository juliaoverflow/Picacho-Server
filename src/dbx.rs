//! Schema for features added after the core mail store: delivery security
//! (MTA-STS cache, TLS and DMARC reporting), content filtering (Bayes,
//! greylisting), Sieve and vacation, IMAP ACL and METADATA, the relay link,
//! the audit log and WebDAV/CalDAV/CardDAV. Queries for each feature live
//! next to the feature (`impl Db` blocks in their modules); this file only
//! creates tables and indexes.
use crate::config::DatabaseKind;
use crate::db::Db;
use anyhow::Result;

fn tables(kind: &DatabaseKind) -> Vec<String> {
    let (id, int, blob) = match kind {
        DatabaseKind::Sqlite => ("INTEGER PRIMARY KEY AUTOINCREMENT", "INTEGER", "BLOB"),
        DatabaseKind::Postgres => ("BIGSERIAL PRIMARY KEY", "BIGINT", "BYTEA"),
    };
    let s = |t: &str| t.replace("{id}", id).replace("{int}", int).replace("{blob}", blob);
    vec![
        // ---- delivery security
        s("CREATE TABLE IF NOT EXISTS mta_sts_cache (domain TEXT PRIMARY KEY, policy_id TEXT NOT NULL, policy TEXT NOT NULL,
            fetched_at {int} NOT NULL, expires_at {int} NOT NULL)"),
        s("CREATE TABLE IF NOT EXISTS tls_results (day TEXT NOT NULL, domain TEXT NOT NULL, policy_type TEXT NOT NULL,
            policy TEXT NOT NULL DEFAULT '', mx TEXT NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
            count {int} NOT NULL DEFAULT 0, PRIMARY KEY (day, domain, policy_type, mx, result))"),
        // What mail claiming to be from a DMARC Policy Domain went through on a
        // day (src/reports/dmarc.rs); hash is of data.
        s("CREATE TABLE IF NOT EXISTS dmarc_rows (day TEXT NOT NULL, domain TEXT NOT NULL, hash TEXT NOT NULL,
            data TEXT NOT NULL, policy TEXT NOT NULL, count {int} NOT NULL, last_seen {int} NOT NULL,
            PRIMARY KEY (day, domain, hash))"),
        s("CREATE TABLE IF NOT EXISTS reports_in (id {id}, kind TEXT NOT NULL, org TEXT NOT NULL, report_id TEXT NOT NULL,
            domain TEXT NOT NULL, begin_ts {int} NOT NULL, end_ts {int} NOT NULL, summary TEXT NOT NULL, data TEXT NOT NULL,
            received_at {int} NOT NULL, UNIQUE (kind, org, report_id))"),
        s("CREATE TABLE IF NOT EXISTS reports_sent (kind TEXT NOT NULL, domain TEXT NOT NULL, day TEXT NOT NULL,
            sent_at {int} NOT NULL, PRIMARY KEY (kind, domain, day))"),
        // ---- filtering
        s("CREATE TABLE IF NOT EXISTS bayes_tokens (account_id {int} NOT NULL, token TEXT NOT NULL,
            spam {int} NOT NULL DEFAULT 0, ham {int} NOT NULL DEFAULT 0, updated_at {int} NOT NULL DEFAULT 0,
            PRIMARY KEY (account_id, token))"),
        s("CREATE TABLE IF NOT EXISTS bayes_totals (account_id {int} PRIMARY KEY, spam {int} NOT NULL DEFAULT 0, ham {int} NOT NULL DEFAULT 0)"),
        s("CREATE TABLE IF NOT EXISTS bayes_learned (account_id {int} NOT NULL, msg TEXT NOT NULL, class TEXT NOT NULL,
            PRIMARY KEY (account_id, msg))"),
        s("CREATE TABLE IF NOT EXISTS greylist (triplet TEXT PRIMARY KEY, first_seen {int} NOT NULL, last_seen {int} NOT NULL,
            passed {int} NOT NULL DEFAULT 0)"),
        // ---- sieve, vacation
        s("CREATE TABLE IF NOT EXISTS sieve_scripts (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            name TEXT NOT NULL, content TEXT NOT NULL, active {int} NOT NULL DEFAULT 0,
            created_at {int} NOT NULL, updated_at {int} NOT NULL, UNIQUE (account_id, name))"),
        s("CREATE TABLE IF NOT EXISTS vacation (account_id {int} PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            enabled {int} NOT NULL DEFAULT 0, subject TEXT, text_body TEXT, html_body TEXT,
            from_date {int}, to_date {int}, days {int} NOT NULL DEFAULT 7)"),
        s("CREATE TABLE IF NOT EXISTS vacation_sent (account_id {int} NOT NULL, handle TEXT NOT NULL, sender TEXT NOT NULL,
            sent_at {int} NOT NULL, PRIMARY KEY (account_id, handle, sender))"),
        // Ids scripts' `duplicate` tests saw, hashed (src/sieve/stored.rs).
        s("CREATE TABLE IF NOT EXISTS sieve_seen (account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            id TEXT NOT NULL, expires_at {int} NOT NULL, PRIMARY KEY (account_id, id))"),
        s("CREATE INDEX IF NOT EXISTS sieve_seen_expires ON sieve_seen (expires_at)"),
        // ---- IMAP ACL and METADATA
        s("CREATE TABLE IF NOT EXISTS acl (mailbox_id {int} NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
            identifier TEXT NOT NULL, rights TEXT NOT NULL, PRIMARY KEY (mailbox_id, identifier))"),
        s("CREATE INDEX IF NOT EXISTS acl_ident ON acl (identifier)"),
        s("CREATE TABLE IF NOT EXISTS metadata (owner_id {int} NOT NULL, mailbox_id {int} NOT NULL, name TEXT NOT NULL,
            value {blob} NOT NULL, PRIMARY KEY (owner_id, mailbox_id, name))"),
        // ---- relay link
        s("CREATE TABLE IF NOT EXISTS relay_peers (id {id}, name TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL, domains TEXT NOT NULL DEFAULT '', active {int} NOT NULL DEFAULT 1,
            created_at {int} NOT NULL, last_seen {int})"),
        // ---- audit log
        s("CREATE TABLE IF NOT EXISTS audit (id {id}, ts {int} NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '')"),
        s("CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts)"),
        // ---- WebDAV / CalDAV / CardDAV
        s("CREATE TABLE IF NOT EXISTS dav_principals (id {id}, username TEXT NOT NULL UNIQUE,
            account_id {int} UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
            password_hash TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
            quota_bytes {int} NOT NULL DEFAULT 0, used_bytes {int} NOT NULL DEFAULT 0, active {int} NOT NULL DEFAULT 1,
            created_at {int} NOT NULL)"),
        s("CREATE TABLE IF NOT EXISTS dav_nodes (id {id}, principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            path TEXT NOT NULL, parent TEXT NOT NULL, collection {int} NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT '',
            blob TEXT NOT NULL DEFAULT '', size {int} NOT NULL DEFAULT 0, etag TEXT NOT NULL DEFAULT '',
            ctype TEXT NOT NULL DEFAULT '', props TEXT NOT NULL DEFAULT '{}', uid TEXT NOT NULL DEFAULT '',
            comp TEXT NOT NULL DEFAULT '', dtstart {int}, dtend {int}, created_at {int} NOT NULL, updated_at {int} NOT NULL,
            UNIQUE (principal_id, path))"),
        s("CREATE INDEX IF NOT EXISTS dav_nodes_parent ON dav_nodes (principal_id, parent)"),
        s("CREATE INDEX IF NOT EXISTS dav_nodes_uid ON dav_nodes (principal_id, parent, uid)"),
        // A collection's members a page at a time, in name order (src/jmap/za_dav.rs).
        s("CREATE INDEX IF NOT EXISTS dav_nodes_parent_path ON dav_nodes (principal_id, parent, path)"),
        s("CREATE TABLE IF NOT EXISTS dav_changes (id {id}, collection_id {int} NOT NULL, name TEXT NOT NULL,
            deleted {int} NOT NULL DEFAULT 0, ts {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS dav_changes_coll ON dav_changes (collection_id, id)"),
        s("CREATE TABLE IF NOT EXISTS dav_locks (token TEXT PRIMARY KEY, principal_id {int} NOT NULL, path TEXT NOT NULL,
            depth TEXT NOT NULL, exclusive {int} NOT NULL, owner TEXT NOT NULL DEFAULT '', expires_at {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS dav_locks_path ON dav_locks (principal_id, path)"),
        // ---- contact directory: groups per source, contact details from claims
        s("CREATE TABLE IF NOT EXISTS account_groups (account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            name TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (account_id, name, source))"),
        // Aliases single sign-on made from group domains (removed when the group goes).
        s("CREATE TABLE IF NOT EXISTS sso_aliases (source TEXT PRIMARY KEY, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE)"),
        s("CREATE TABLE IF NOT EXISTS account_profiles (account_id {int} PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            data TEXT NOT NULL DEFAULT '{}', updated_at {int} NOT NULL)"),
        // What each viewer's directory book last held, and the changes since
        // (sync tokens for CardDAV, change states for JMAP).
        s("CREATE TABLE IF NOT EXISTS directory_seen (viewer_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            person_id {int} NOT NULL, etag TEXT NOT NULL, PRIMARY KEY (viewer_id, person_id))"),
        s("CREATE TABLE IF NOT EXISTS directory_changes (id {id}, viewer_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            person_id {int} NOT NULL, deleted {int} NOT NULL DEFAULT 0, ts {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS directory_changes_viewer ON directory_changes (viewer_id, id)"),
        // ---- orphaned-object sweep bookmark
        s("CREATE TABLE IF NOT EXISTS gc_seen (key TEXT PRIMARY KEY, first_seen {int} NOT NULL)"),
        // ---- SCRAM-SHA-256 keys (src/scram.rs): one salt per account
        s("CREATE TABLE IF NOT EXISTS scram_salts (account_id {int} PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            salt TEXT NOT NULL, iterations {int} NOT NULL)"),
        s("CREATE TABLE IF NOT EXISTS scram_credentials (account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            cred TEXT NOT NULL, stored_key TEXT NOT NULL, server_key TEXT NOT NULL, PRIMARY KEY (account_id, cred))"),
        // ---- message tracking (MTRK, MTQP: src/mtrk.rs)
        s("CREATE TABLE IF NOT EXISTS mtrk (envid TEXT NOT NULL, certifier TEXT NOT NULL, expires_at {int} NOT NULL,
            arrived_at {int} NOT NULL, PRIMARY KEY (envid, certifier))"),
        s("CREATE TABLE IF NOT EXISTS mtrk_rcpts (envid TEXT NOT NULL, certifier TEXT NOT NULL, rcpt TEXT NOT NULL,
            orcpt TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, status TEXT NOT NULL, remote_mta TEXT NOT NULL DEFAULT '',
            diag TEXT NOT NULL DEFAULT '', updated_at {int} NOT NULL, PRIMARY KEY (envid, certifier, rcpt))"),
        // ---- JMAP push subscriptions (src/jmap/push.rs)
        s("CREATE TABLE IF NOT EXISTS push_subscriptions (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            device_client_id TEXT NOT NULL, url TEXT NOT NULL, p256dh TEXT NOT NULL DEFAULT '', auth TEXT NOT NULL DEFAULT '',
            expires_at {int} NOT NULL, types TEXT NOT NULL DEFAULT '', verification_code TEXT NOT NULL, verified {int} NOT NULL DEFAULT 0,
            last_state TEXT NOT NULL DEFAULT '', created_at {int} NOT NULL)"),
        // ---- snoozed mail (src/snooze.rs)
        s("CREATE TABLE IF NOT EXISTS snoozes (message_id {int} PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE, until {int} NOT NULL,
            move_to {int} NOT NULL DEFAULT 0, keywords TEXT NOT NULL DEFAULT '{}', woken {int} NOT NULL DEFAULT 0)"),
        s("CREATE INDEX IF NOT EXISTS snoozes_due ON snoozes (woken, until)"),
        // ---- WebDAV Push (src/dav/push.rs). `node_id` has no foreign key:
        // a removed collection's subscriptions are told of it first.
        s("CREATE TABLE IF NOT EXISTS dav_push (id {id}, principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            node_id {int} NOT NULL, token TEXT NOT NULL UNIQUE, url TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
            content {int} NOT NULL, props {int} NOT NULL, expires_at {int} NOT NULL, told {int} NOT NULL, UNIQUE (node_id, principal_id, url))"),
        // ---- S/MIME status at delivery (src/smime.rs)
        s("CREATE TABLE IF NOT EXISTS smime_status (blob TEXT PRIMARY KEY, status TEXT NOT NULL, errors TEXT NOT NULL DEFAULT '[]',
            checked_at {int} NOT NULL)"),
        // ---- zero-access folder key records (src/jmap/za_rest.rs)
        s("CREATE TABLE IF NOT EXISTS za_folders (account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, folder TEXT NOT NULL,
            version {int} NOT NULL, record TEXT NOT NULL, created_at {int} NOT NULL, PRIMARY KEY (account_id, folder, version))"),
        // ---- the key each sealed DAV blob is sealed to (src/za.rs, `KeyRef`), so
        // reseal passes find what isn't sealed to its collection's key in SQL
        s("CREATE TABLE IF NOT EXISTS za_dav_keys (blob TEXT PRIMARY KEY, key_ref TEXT NOT NULL)"),
        // ---- the content key of an object bound into collections with different
        // keys, sealed to each of theirs (src/za_bindings.rs)
        s("CREATE TABLE IF NOT EXISTS za_dav_extra_keys (blob TEXT NOT NULL, folder TEXT NOT NULL, version {int} NOT NULL,
            ek TEXT NOT NULL, PRIMARY KEY (blob, folder))"),
        // ---- zero-access Web Push (src/jmap/za_events.rs); the code is kept as its SHA-256
        s("CREATE TABLE IF NOT EXISTS za_push_subscriptions (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            device_client_id TEXT NOT NULL, url TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, expires_at {int} NOT NULL,
            verification_code TEXT NOT NULL, verified {int} NOT NULL DEFAULT 0, last_state TEXT NOT NULL DEFAULT '', baseline TEXT NOT NULL DEFAULT '',
            created_at {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS za_push_subscriptions_acc ON za_push_subscriptions (account_id, device_client_id)"),
        s("CREATE INDEX IF NOT EXISTS za_push_subscriptions_expires ON za_push_subscriptions (expires_at)"),
        // ---- zero-access calendars and contacts (src/za_collections.rs): whether
        // collection properties written in plaintext are sealed, the busy
        // periods an app published, and collections shared with other
        // zero-access accounts with their folder keys sealed to them.
        s("CREATE TABLE IF NOT EXISTS za_dav_settings (account_id {int} PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            seal_props {int} NOT NULL DEFAULT 0, updated {int} NOT NULL)"),
        s("CREATE TABLE IF NOT EXISTS za_freebusy (account_id {int} PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
            range_start {int} NOT NULL, range_end {int} NOT NULL, periods TEXT NOT NULL, updated {int} NOT NULL)"),
        s("CREATE TABLE IF NOT EXISTS za_shares (id {id}, owner_account {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            collection_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE,
            sharee_account {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, rights TEXT NOT NULL, created_at {int} NOT NULL,
            UNIQUE (collection_id, sharee_account))"),
        s("CREATE INDEX IF NOT EXISTS za_shares_sharee ON za_shares (sharee_account)"),
        s("CREATE TABLE IF NOT EXISTS za_share_keys (share_id {int} NOT NULL REFERENCES za_shares(id) ON DELETE CASCADE,
            version {int} NOT NULL, sharee_version {int} NOT NULL, sealed TEXT NOT NULL, PRIMARY KEY (share_id, version))"),
        // ---- DAV sharing (src/dav/share.rs)
        s("CREATE TABLE IF NOT EXISTS dav_acl (node_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE,
            grantee_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE, access TEXT NOT NULL, PRIMARY KEY (node_id, grantee_id))"),
        s("CREATE INDEX IF NOT EXISTS dav_acl_grantee ON dav_acl (grantee_id)"),
        // Folders shared with groups (src/dav/file_groups.rs), by name in lower case.
        s("CREATE TABLE IF NOT EXISTS dav_group_acl (node_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE,
            group_key TEXT NOT NULL, access TEXT NOT NULL, PRIMARY KEY (node_id, group_key))"),
        s("CREATE INDEX IF NOT EXISTS dav_group_acl_group ON dav_group_acl (group_key)"),
        // The groups each person was last found in by LDAP or single sign-on
        // (src/dav/outside_groups.rs).
        s("CREATE TABLE IF NOT EXISTS dav_group_seen (principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            group_key TEXT NOT NULL, PRIMARY KEY (principal_id, group_key))"),
        // Invitations not accepted (src/dav/invites.rs): one that is becomes
        // a row of dav_acl. `hidden`: removed by its receiver unanswered.
        s("CREATE TABLE IF NOT EXISTS dav_invites (id {id}, node_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE,
            grantee_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE, access TEXT NOT NULL, declined {int} NOT NULL DEFAULT 0,
            hidden {int} NOT NULL DEFAULT 0, comment TEXT NOT NULL DEFAULT '', created_at {int} NOT NULL, UNIQUE (node_id, grantee_id))"),
        s("CREATE INDEX IF NOT EXISTS dav_invites_grantee ON dav_invites (grantee_id)"),
        // What people answered, for the owner to read and remove: the last
        // answer of each to each collection.
        s("CREATE TABLE IF NOT EXISTS dav_invite_replies (id {id}, owner_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            node_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE, sharee_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            accepted {int} NOT NULL, comment TEXT NOT NULL DEFAULT '', created_at {int} NOT NULL, UNIQUE (node_id, sharee_id))"),
        s("CREATE INDEX IF NOT EXISTS dav_invite_replies_owner ON dav_invite_replies (owner_id)"),
        // ---- what each person chose for a collection they see (JMAP
        // isSubscribed/isVisible): read a principal at a time, by the key.
        s("CREATE TABLE IF NOT EXISTS dav_user_props (principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            node_id {int} NOT NULL REFERENCES dav_nodes(id) ON DELETE CASCADE, props TEXT NOT NULL DEFAULT '{}', PRIMARY KEY (principal_id, node_id))"),
        // Changes only one person sees in an account shared with them (their
        // own color, isSubscribed, ...): its JMAP /changes there read these
        // besides the owner's (src/jmap/shared.rs), by this index.
        s("CREATE TABLE IF NOT EXISTS shared_changes (id {id}, viewer_id {int} NOT NULL, owner_id {int} NOT NULL, kind TEXT NOT NULL,
            obj_id {int} NOT NULL, ts {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS shared_changes_view ON shared_changes (viewer_id, owner_id, kind, id)"),
        // ---- public read-only file links (src/dav/links.rs): a link is to a
        // resource (it follows MOVEs and overwrites, not COPYs); only the
        // token's SHA-256 is kept. The unique key answers every download;
        // the owner index lists and cleans up a principal's links; the
        // expiry index serves the daily prune.
        s("CREATE TABLE IF NOT EXISTS dav_links (id {id}, principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            resource_id {int} NOT NULL, token_hash TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
            created_at {int} NOT NULL, expires_at {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS dav_links_owner ON dav_links (principal_id, resource_id)"),
        s("CREATE INDEX IF NOT EXISTS dav_links_expires ON dav_links (expires_at)"),
        // ---- JMAP notifications and masked addresses
        s("CREATE TABLE IF NOT EXISTS jmap_notifications (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, data TEXT NOT NULL, created_at {int} NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS jmap_notifications_acc ON jmap_notifications (account_id, kind)"),
        s("CREATE TABLE IF NOT EXISTS masked_emails (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            alias_id {int} NOT NULL UNIQUE, state TEXT NOT NULL, for_domain TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', created_at {int} NOT NULL, last_message_at {int})"),
        // ---- IMAP ANNOTATE (RFC 5257): owner 0 = shared value
        s("CREATE TABLE IF NOT EXISTS annotations (message_id {int} NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            owner_id {int} NOT NULL, entry TEXT NOT NULL, value {blob} NOT NULL, PRIMARY KEY (message_id, owner_id, entry))"),
        // ---- Send As / Send on Behalf grants (src/delegation.rs): the account
        // may send as the mailbox at `address`. The unique key answers the
        // check at every submission; the address index, the mailbox's
        // delegates and its removal.
        s("CREATE TABLE IF NOT EXISTS send_delegations (id {id}, account_id {int} NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            address TEXT NOT NULL, kind TEXT NOT NULL, created_at {int} NOT NULL, copy_to_sent {int} NOT NULL DEFAULT 0,
            UNIQUE (account_id, address))"),
        s("CREATE INDEX IF NOT EXISTS send_delegations_address ON send_delegations (address)"),
        // ---- who a person is in events (src/dav/participant.rs): what they
        // chose for each of their addresses. No name: the account's.
        s("CREATE TABLE IF NOT EXISTS participant_identities (id {id}, principal_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            address TEXT NOT NULL, name TEXT, removed {int} NOT NULL DEFAULT 0, is_default {int} NOT NULL DEFAULT 0,
            UNIQUE (principal_id, address))"),
        // ---- calendar delegates (src/dav/proxy.rs): someone may be in both
        // of an owner's groups.
        s("CREATE TABLE IF NOT EXISTS dav_proxies (owner_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE,
            delegate_id {int} NOT NULL REFERENCES dav_principals(id) ON DELETE CASCADE, writes {int} NOT NULL,
            PRIMARY KEY (owner_id, delegate_id, writes))"),
        s("CREATE INDEX IF NOT EXISTS dav_proxies_delegate ON dav_proxies (delegate_id)"),
        // ---- delivery reports and read receipts for sent mail
        // (src/submission_reports.rs): what names a submission in them, and
        // what each linked one said of a recipient.
        s("CREATE TABLE IF NOT EXISTS submission_refs (submission_id {int} PRIMARY KEY REFERENCES submissions(id) ON DELETE CASCADE,
            account_id {int} NOT NULL, msgid TEXT NOT NULL, envid TEXT NOT NULL)"),
        s("CREATE INDEX IF NOT EXISTS submission_refs_msgid ON submission_refs (account_id, msgid)"),
        s("CREATE INDEX IF NOT EXISTS submission_refs_envid ON submission_refs (account_id, envid)"),
        s("CREATE TABLE IF NOT EXISTS submission_reports (id {id}, submission_id {int} NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, rcpt TEXT NOT NULL, action TEXT NOT NULL, blob TEXT NOT NULL, created_at {int} NOT NULL,
            UNIQUE (submission_id, kind, rcpt, blob))"),
    ]
}

/// Create the extra tables, add new columns to old ones, and set up the
/// full-text index. Safe to run on every start.
pub async fn migrate(db: &Db, full_text: bool) -> Result<()> {
    for stmt in tables(&db.kind) {
        sqlx::query(sqlx::AssertSqlSafe(&*stmt)).execute(&db.pool).await?;
    }
    let int = if db.kind == DatabaseKind::Sqlite { "INTEGER" } else { "BIGINT" };
    // Queue: DSN parameters, REQUIRETLS, delay notices.
    for col in [
        "dsn TEXT NOT NULL DEFAULT ''".to_string(),
        "requiretls INTEGER NOT NULL DEFAULT 0".replace("INTEGER", int),
        format!("delay_notified {int} NOT NULL DEFAULT 0"),
        "peer TEXT NOT NULL DEFAULT ''".to_string(),
    ] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE queue ADD COLUMN {col}"))).execute(&db.pool).await;
    }
    sqlx::query("CREATE INDEX IF NOT EXISTS queue_peer ON queue (peer, status)").execute(&db.pool).await?;
    // Relay peers: the classes of solicitations they refuse.
    let _ = sqlx::query("ALTER TABLE relay_peers ADD COLUMN no_soliciting TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
    // Accounts: spam preferences (JSON), DAV link mode.
    let _ = sqlx::query("ALTER TABLE accounts ADD COLUMN prefs TEXT NOT NULL DEFAULT '{}'").execute(&db.pool).await;
    // Mailboxes: per-folder retention override (days, 0 = server default).
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE mailboxes ADD COLUMN retention_days {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // Directory changes: the change that made the person visible (created vs updated in JMAP).
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE directory_changes ADD COLUMN added {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // Send As / on Behalf grants: file a copy in the mailbox's Sent.
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE send_delegations ADD COLUMN copy_to_sent {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // Uploads: when the blob was created (sweep).
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE blob_refs ADD COLUMN created_at {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // DAV bindings (RFC 5842, src/dav/bind.rs): each node row is a binding to
    // a resource; the rows of one resource share its id (the id of the row
    // that first held it). Rows from before are each a resource of their own.
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE dav_nodes ADD COLUMN resource_id {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // Public file links: Argon2 of the password, empty for none.
    let _ = sqlx::query("ALTER TABLE dav_links ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
    // ...and the token, sealed, where it's kept (src/dav/link_kept.rs).
    let _ = sqlx::query("ALTER TABLE dav_links ADD COLUMN token_sealed TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
    // Groups: when their source last said so. Those from before are of no
    // known age (0), so they don't count where age matters.
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE account_groups ADD COLUMN told_at {int} NOT NULL DEFAULT 0"))).execute(&db.pool).await;
    // Zero-access folder keys (src/za.rs): the record's public key, and
    // whether the app proved the service key when registering it (and under
    // which service key version). Only proven keys are sealed to; records
    // from before stay unproven until registered again with a proof.
    for col in ["public_key TEXT NOT NULL DEFAULT ''".to_string(), format!("verified {int} NOT NULL DEFAULT 0"), format!("service_version {int} NOT NULL DEFAULT 0")] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE za_folders ADD COLUMN {col}"))).execute(&db.pool).await;
    }
    // Zero-access push subscriptions (src/jmap/za_events.rs): the mailboxes
    // as each last heard of them.
    let _ = sqlx::query("ALTER TABLE za_push_subscriptions ADD COLUMN baseline TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
    // ...and what each follows: mail, calendars, contacts.
    let _ = sqlx::query("ALTER TABLE za_push_subscriptions ADD COLUMN types TEXT NOT NULL DEFAULT 'mail'").execute(&db.pool).await;
    // Snoozed mail: the folder a script named, as JSON (src/sieve/snooze.rs).
    let _ = sqlx::query("ALTER TABLE snoozes ADD COLUMN target TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
    // Uploads and push subscriptions: the data their maker reached, empty for
    // mail and everything else (src/auth.rs `Reach::mark`).
    for table in ["uploads", "push_subscriptions"] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {table} ADD COLUMN reach TEXT NOT NULL DEFAULT ''"))).execute(&db.pool).await;
    }
    sqlx::query("CREATE INDEX IF NOT EXISTS dav_nodes_resource ON dav_nodes (resource_id)").execute(&db.pool).await?;
    sqlx::query("UPDATE dav_nodes SET resource_id = id WHERE resource_id = 0").execute(&db.pool).await?;
    // Zero-access accounts' calendar objects don't say whether they're events,
    // tasks or notes (src/za_collections.rs `hidden_comp`).
    crate::za_collections::hide_comps(db, None).await?;
    // Counts for RFC 7489 reports, by From domain: without the policy domain,
    // selectors and alignment RFC 9990 asks for, they can't be reported.
    sqlx::query("DROP TABLE IF EXISTS dmarc_records").execute(&db.pool).await?;
    if full_text {
        if let Err(e) = full_text_index(db).await {
            tracing::warn!("full-text index unavailable, searches will scan: {e:#}");
        }
    }
    Ok(())
}

async fn full_text_index(db: &Db) -> Result<()> {
    match db.kind {
        DatabaseKind::Sqlite => {
            // An earlier build indexed the wrong column; drop it.
            for stmt in [
                "DROP TRIGGER IF EXISTS messages_fts_ai",
                "DROP TRIGGER IF EXISTS messages_fts_ad",
                "DROP TRIGGER IF EXISTS messages_fts_au",
                "DROP TABLE IF EXISTS messages_fts",
                // Trigram tokens answer substring queries (IMAP semantics).
                "CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(text, tokenize='trigram')",
                "CREATE TRIGGER IF NOT EXISTS message_fts_ad AFTER DELETE ON messages BEGIN DELETE FROM message_fts WHERE rowid = old.id; END",
            ] {
                sqlx::query(stmt).execute(&db.pool).await?;
            }
        }
        DatabaseKind::Postgres => {
            let _ = sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_trgm").execute(&db.pool).await;
            sqlx::query("DROP INDEX IF EXISTS messages_body_trgm").execute(&db.pool).await?;
            sqlx::query("CREATE TABLE IF NOT EXISTS message_fts (id BIGINT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE, text TEXT NOT NULL)").execute(&db.pool).await?;
            sqlx::query("CREATE INDEX IF NOT EXISTS message_fts_trgm ON message_fts USING gin (text gin_trgm_ops)").execute(&db.pool).await?;
        }
    }
    db.fts.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

pub fn fts_id_col(db: &Db) -> &'static str {
    if db.kind == DatabaseKind::Sqlite {
        "rowid"
    } else {
        "id"
    }
}

/// Index messages that aren't indexed yet (new, copied or from before the
/// index existed). Runs in the background; searches treat unindexed
/// messages as candidates, so results are never missing anything.
pub fn spawn_indexer(state: crate::state::State) {
    if !state.db.fts.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    crate::util::keep_running("the search index", move || {
        let state = state.clone();
        async move {
            loop {
                let col = fts_id_col(&state.db);
                let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT id, blob FROM messages WHERE id NOT IN (SELECT {col} FROM message_fts) AND blob NOT LIKE 'z/%' ORDER BY id DESC LIMIT 200")))
                    .fetch_all(&state.db.pool)
                    .await
                    .unwrap_or_default();
                if rows.is_empty() {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => continue,
                        _ = state.shutdown.cancelled() => return,
                    }
                }
                for r in rows {
                    use sqlx::Row;
                    let id: i64 = r.get(0);
                    let blob: String = r.get(1);
                    let text = match state.blobs.get(&blob).await {
                        Ok(raw) => tokio::task::spawn_blocking(move || {
                            let c = crate::imap::search::Content::load(raw);
                            let mut t = String::new();
                            for (n, v) in &c.headers {
                                t.push_str(n);
                                t.push_str(": ");
                                t.push_str(&v.to_lowercase());
                                t.push('\n');
                            }
                            t.push('\n');
                            t.push_str(&c.body);
                            t
                        })
                        .await
                        .unwrap_or_default(),
                        Err(_) => String::new(),
                    };
                    let _g = state.db.wl().await;
                    let q = if state.db.kind == DatabaseKind::Sqlite {
                        "INSERT OR REPLACE INTO message_fts (rowid, text) VALUES ($1, $2)"
                    } else {
                        "INSERT INTO message_fts (id, text) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET text = excluded.text"
                    };
                    let _ = sqlx::query(q).bind(id).bind(text).execute(&state.db.pool).await;
                    if state.shutdown.is_cancelled() {
                        return;
                    }
                }
            }
        }
    });
}

/// Terms that must all appear (top-level AND of BODY / HEADER keys).
fn fts_terms(k: &crate::imap::search::Key, out: &mut Vec<String>) {
    use crate::imap::search::Key;
    match k {
        Key::Body(t) | Key::Header(_, t) => {
            let s = String::from_utf8_lossy(t).to_lowercase();
            if s.chars().count() >= 3 {
                out.push(s);
            }
        }
        Key::And(v) => v.iter().for_each(|x| fts_terms(x, out)),
        _ => {}
    }
}

/// UIDs in a mailbox that might match `key`, or None when the index can't
/// narrow it down (no usable terms, index off).
pub async fn fts_candidates(db: &Db, mailbox_id: i64, key: &crate::imap::search::Key) -> Option<std::collections::HashSet<i64>> {
    use sqlx::Row;
    if !db.fts.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let mut terms = vec![];
    fts_terms(key, &mut terms);
    let term = terms.into_iter().max_by_key(|t| t.len())?;
    let rows = match db.kind {
        DatabaseKind::Sqlite => {
            let phrase = format!("\"{}\"", term.replace('"', "\"\""));
            sqlx::query(
                "SELECT uid FROM messages WHERE mailbox_id = $1 AND (id IN (SELECT rowid FROM message_fts WHERE message_fts MATCH $2)
                 OR id NOT IN (SELECT rowid FROM message_fts))",
            )
            .bind(mailbox_id)
            .bind(phrase)
            .fetch_all(&db.pool)
            .await
        }
        DatabaseKind::Postgres => {
            let like = format!("%{}%", term.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            sqlx::query(
                "SELECT m.uid FROM messages m LEFT JOIN message_fts f ON f.id = m.id WHERE m.mailbox_id = $1 AND (f.id IS NULL OR f.text ILIKE $2)",
            )
            .bind(mailbox_id)
            .bind(like)
            .fetch_all(&db.pool)
            .await
        }
    };
    match rows {
        Ok(r) => Some(r.iter().map(|x| x.get::<i64, _>(0)).collect()),
        Err(e) => {
            tracing::debug!("fts query: {e}");
            None
        }
    }
}

/// Ids of an account's messages that might contain `term` (lowercase) in
/// their headers or body text: the indexed ones that do, and every one not
/// indexed yet. None when the index can't answer (off, or the query failed);
/// the caller then has to look at every message. Zero-access messages are
/// never indexed, so they're always candidates.
///
/// On SQLite, terms shorter than a trigram can't use the FTS5 index; they
/// scan the indexed text instead (stored lowercased, so `instr` matches as
/// case-insensitively as the search), which still spares reading and
/// parsing every message.
pub async fn fts_account_candidates(db: &Db, account_id: i64, term: &str) -> Option<std::collections::HashSet<i64>> {
    use sqlx::Row;
    if !db.fts.load(std::sync::atomic::Ordering::Relaxed) || term.is_empty() {
        return None;
    }
    let rows = match db.kind {
        DatabaseKind::Sqlite if term.chars().count() < 3 => {
            sqlx::query(
                "SELECT m.id FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id LEFT JOIN message_fts f ON f.rowid = m.id
                 WHERE b.account_id = $1 AND (f.rowid IS NULL OR instr(f.text, $2) > 0)",
            )
            .bind(account_id)
            .bind(term)
            .fetch_all(&db.pool)
            .await
        }
        DatabaseKind::Sqlite => {
            let phrase = format!("\"{}\"", term.replace('"', "\"\""));
            sqlx::query(
                "SELECT m.id FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE b.account_id = $1
                 AND (m.id IN (SELECT rowid FROM message_fts WHERE message_fts MATCH $2)
                      OR NOT EXISTS (SELECT 1 FROM message_fts f WHERE f.rowid = m.id))",
            )
            .bind(account_id)
            .bind(phrase)
            .fetch_all(&db.pool)
            .await
        }
        DatabaseKind::Postgres => {
            let like = format!("%{}%", term.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            sqlx::query(
                "SELECT m.id FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id LEFT JOIN message_fts f ON f.id = m.id
                 WHERE b.account_id = $1 AND (f.id IS NULL OR f.text ILIKE $2)",
            )
            .bind(account_id)
            .bind(like)
            .fetch_all(&db.pool)
            .await
        }
    };
    match rows {
        Ok(r) => Some(r.iter().map(|x| x.get::<i64, _>(0)).collect()),
        Err(e) => {
            tracing::debug!("fts query: {e}");
            None
        }
    }
}
