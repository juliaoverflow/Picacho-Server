<p align="center">
  <img src="assets/brand/icon.png" width="128" height="128" alt="Picacho Server icon">
</p>

<h1 align="center">Picacho Server</h1>

<p align="center"><strong>A secure, fast mail server for every domain you have.</strong></p>

<p align="center">
  <a href="https://github.com/pinaltech/Picacho-Server/actions/workflows/ci.yml"><img src="https://github.com/pinaltech/Picacho-Server/actions/workflows/ci.yml/badge.svg?branch=main" alt="Build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-18b965" alt="License: MIT"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/version-0.1.0-18b965" alt="Version"></a>
</p>

<p align="center">Made by <a href="https://pinal.tech">Pinal Technologies</a> with ❤️</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/accounts-dark.png">
  <img src="docs/screenshots/accounts-light.png" alt="The Picacho Server console: the account list beside an open account with its profile, quota and folders">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/domain-dark.png">
  <img src="docs/screenshots/domain-light.png" alt="A domain open in the console, with how its mail is handled and the DNS records to publish">
</picture>

<sub>Screenshots use sample accounts on example.com.</sub>

Picacho Server is a mail server written in Rust: IMAP, JMAP, SMTP (MX and submission), CalDAV, CardDAV and WebDAV, outbound relaying and webhooks in one binary. It comes with a Svelte postmaster console designed after the [Picacho](https://github.com/pinaltech/Picacho) mail app, with light and dark palettes and Picacho's accent colors.

## Features

- **IMAP4rev1 and IMAP4rev2** (RFC 9051, after `ENABLE IMAP4rev2`: ESEARCH replies, no \\Recent, UTF-8 names) with LITERAL+, SASL-IR, IDLE, NAMESPACE, UIDPLUS, MOVE, UNSELECT, CHILDREN, SPECIAL-USE, CREATE-SPECIAL-USE, ID, ENABLE, **CONDSTORE, QRESYNC, ESEARCH, ESORT, CONTEXT=SEARCH, CONTEXT=SORT, SORT, SORT=DISPLAY, THREAD=ORDEREDSUBJECT, THREAD=REFERENCES, THREAD=REFS, BINARY, CONVERT, MULTIAPPEND, CATENATE, LIST-EXTENDED, LIST-STATUS, QUOTA, WITHIN, STATUS=SIZE, OBJECTID, OBJECTID+, SAVEDATE, PREVIEW, APPENDLIMIT, REPLACE, SEARCHRES, UTF8=ACCEPT (with UTF-8 APPEND), UIDONLY, UIDBATCHES, PARTIAL, NOTIFY, URLAUTH, URLAUTH=BINARY, MULTISEARCH, SEARCH=FUZZY, METADATA-SERVER, JMAPACCESS, INPROGRESS, LIST-MYRIGHTS, LIST-METADATA, MESSAGELIMIT, SAVELIMIT, UNAUTHENTICATE, LANGUAGE, I18NLEVEL=2, FILTERS, ANNOTATE-EXPERIMENT-1, LOGIN-REFERRALS, MAILBOX-REFERRALS**. MESSAGELIMIT/SAVELIMIT (RFC 9738) cap how many messages one command may touch (`limits.imap_message_limit`, `limits.imap_save_limit`): UID commands do the highest UIDs and say where they stopped. Searches and sorts can be kept current (RFC 5267), up to 8 per connection. CONVERT (RFC 5259) changes a text's charset, takes the PDF preview out of iWork documents, turns EPUB into text, and pictures (JPEG, PNG, GIF, WebP, TIFF, BMP, AVIF, SVG) into JPEG or PNG, made to fit `pix-x` by `pix-y`, upright and without their metadata. GIF and WebP animations can become a smaller GIF or APNG. Text in SVG is drawn in fonts the server brings; AVIF can be made of tiles or in HDR, which comes out as sRGB. SVG and AVIF are read in a separate process with limits on time, memory and files. Folders under `Shared/` can be made, renamed and deleted as the rights allow (`k`, `x`), with the rules JMAP has; in one's own account CREATE copies the parent's ACL with `imap.create_inherits_acl` (off by default, never in zero-access accounts). With `imap.move_between_accounts` (off by default) RENAME also moves a folder and all inside it to another account, in one step and with its ids. It takes `x`, `r`, `t` and `e` on someone else's folder, and `k`, `i` and the rights for its flags on someone else's parent. The old ACL doesn't go along. LANGUAGE (RFC 5255) gives every reply in German, French or Spanish; COMPARATOR picks `i;unicode-casemap` or `i;octet` for SEARCH and SORT. FILTERS (RFC 5466) runs searches saved as `/private/filters/values/<name>` metadata. ANNOTATE (RFC 5257) keeps per-message notes, searchable and sortable, copied along with the message. **Referrals** (RFC 2221, RFC 2193) send an account's sign-ins, or some of its folders, to another IMAP server (`/api/v1/accounts/{id}/referrals`). **IMAPSIEVE** (RFC 6785) runs Sieve scripts when messages are added to or flagged in a folder (for example, moved to Junk). **SNOOZE** (draft-ietf-extra-email-snooze-00; off by default: live setting `imap.snooze`, *Storage & limits → Snoozing*) moves mail to the `\Snoozed` folder, made if there is none, until a given time; while it's on, APPEND, COPY, MOVE and REPLACE into that folder are refused, so apps that snooze by moving mail there, as Picacho does over IMAP, stop working. Long commands send INPROGRESS progress reports (RFC 9585), so clients keep waiting (`limits.imap_progress_ms`). MOVE within an account keeps each message's EMAILID. **OBJECTID+** (draft-ietf-mailmaint-imap-objectid-bis-09), once a client uses it, gives ids with their account's (both the same as JMAP's) and selects a mailbox by id, whatever it's called now. Administrators see **QUOTASET** and set their own mailbox's limits with SETQUOTA; other accounts' are set in the console or the admin API. A folder can be made for memos (`\Memos`, RFC 9979; JMAP's `memos` role). Mailbox names are stored in modified UTF-7, so UTF-8 and older clients see the same folders. Passes the base protocol of Dovecot's **imaptest** suite (0/460 failures; extensions under [Testing](#testing)) and its multi-client stress test with no consistency errors.
- **JMAP** (RFC 8620 core, RFC 8621 mail, submission, RFC 9425 quota, RFC 9404 blob, RFC 9007 MDN): Email/set creates messages from `bodyStructure` and `header:` properties and refuses what it can't use by name; Email/query's `header` filter matches any field; mail folders are shared with `shareWith` (RFC 9670), kept as the IMAP ACL, and people they're shared with can mark, file, add and remove mail there, and make, rename, move and destroy folders (`k` and `x`; a new folder gets its parent's ACL), as their rights allow; mail is snoozed by the server (`urn:ietf:params:jmap:mail:snooze`), which moves it back on time with no app running; Mailbox (get/query/set/changes/queryChanges; Mailbox/query takes `filterAsTree`, `sortAsTree`, AND/OR/NOT filters and the `sortOrder` and `name` comparators, pages with `position`, `anchor`/`anchorOffset` and `limit` over the tree order, and its query state remembers the tree flags, so a Mailbox/queryChanges that doesn't repeat them keeps the tree order; `isSubscribed` is the IMAP subscription, so IMAP SUBSCRIBE/UNSUBSCRIBE show up in Mailbox/changes, a new mailbox created with `isSubscribed: false` stays unsubscribed even where IMAP had subscribed its name, and renaming or moving a mailbox carries its own and its children's subscriptions to the new names), Email (get/query/set/changes/import/parse/copy; **Email/copy** within the account puts a copy of a message in another mailbox, sharing its stored body, keeping its keywords and `receivedAt` unless the create sets them (any other property is `invalidProperties`) and its thread, and with `onSuccessDestroyOriginal` follows with the Email/set that destroys the originals; and from an account shared with the sign-in, see below), **shared accounts** (an account that has shared IMAP mailboxes with the sign-in through ACLs, RFC 4314, is listed in its JMAP session under its own id with `isPersonal` false: mailboxes with the `l` right are listed, emails in those with `r` can be read, downloaded and copied out with Email/copy and Blob/copy into the sign-in's own account, and with `t` and `e` they can be destroyed, so `onSuccessDestroyOriginal` makes a copy a move; flags, filing, adding mail and changing folders follow the other rights, and the account is `isReadOnly` when no mailbox grants any of them; Email/queryChanges and Mailbox/queryChanges there ask for the query to be run again, and zero-access accounts are never shared this way; **shared calendars, task lists and address books** appear the same way: an owner who granted the sign-in Read or Read-Write on one (CalDAV/CardDAV ACL or JMAP `shareWith`) is an account with the Calendars, Tasks or Contacts capability, merged with its mail entry if there is one, where only what's shared is listed, with `myRights` as granted and never `isDefault`; with Read the collections and their events, tasks and cards can be read, downloaded and copied into one's own account (`/copy` with that `fromAccountId`, landing in one's default unless the copy names a collection), with Read-Write also created, changed and destroyed, the owner getting a CalendarEventNotification or TaskNotification and no scheduling messages going out in the owner's name; the collection's description, sharing and an address book's name stay the owner's (`forbidden`), but each person sets their own `sortOrder` and `isSubscribed`, and on calendars and task lists their own `name`, `color`, `timeZone`, `isVisible`, default alerts and (calendars) `includeInAvailability`, which nobody else sees: name, color and time zone are the owner's until set and again when set to null, alerts start as none, and a shared calendar counts in one's own busy time only with `includeInAvailability`, told only to those who may know that calendar's busy time; `/changes` there leaves out what isn't shared and reports what stopped being shared as destroyed, `/queryChanges` compares with what the sign-in was given before, so it names nothing that wasn't shared with it, and free/busy-only grants aren't listed (they count for Principal/getAvailability); one's own color, subscription and the like are logged for oneself alone, so the owner isn't told of them, and calendar, task and contact states in a shared account are `<owner's state>.<one's own>`; a standalone DAV account (one without a mail account) that shares is an account too, `a-<principal>`, with only what it shares; and EventSource, WebSocket push and Web Push report the states of accounts shared with the sign-in as they move (looked at every few seconds), alongside its own; the WebSocket's `pushState` covers them too (the own state, then `~` and theirs where any are shared), so a client coming back with it is told at once what moved in each; EventSource events carry the same as their `id`, and a stream opened with `Last-Event-ID` likewise starts with what moved since; WebSocket push honours `dataTypes` for the sign-in's account and shared ones; and Web Push keeps the same for each subscription, so what moved while the server was down is pushed once it's back), Thread, Identity (get/set/changes; mailboxes the account may **send as or on behalf of** are built-in identities `i<account>d<grant>` with `pinal.tech:delegation` `sendAs` or `onBehalf`), EmailSubmission (get/query/set/changes/queryChanges, with **send later** through `HOLDUNTIL`/`HOLDFOR`, **undo** while held, and per-recipient `deliveryStatus`, which bounces and read receipts that come back fill in: `dsnBlobIds`, `mdnBlobIds`; reports about mail sent before they were linked are linked once after the upgrade, where that mail is still here or had an ENVID), **full-body search** (Email/query `body` and `text` filters search the whole text of every body part, not just the preview; `text` also covers From, To, Cc, Bcc and Subject) with **SearchSnippet/get** (the subject and about 200 characters of body around the match, HTML-escaped with matches in `<mark>` tags, at most 255 octets), Quota (get/query), Blob/upload, Blob/copy (within the account a blob keeps its id; from a shared account it becomes an upload of the sign-in's), ranged Blob/get with digests, Blob/lookup, MDN/send and MDN/parse (read receipts), Email/queryChanges, result references, uploads/downloads, EventSource push, which names the types that changed, a session state that moves only with the session itself, **JMAP over WebSocket** (RFC 8887, with push; over HTTP/1.1 and as a stream of an HTTP/2 connection, RFC 8441; compressed with permessage-deflate, RFC 7692, in windows of 512 bytes to 32 KiB) and **Web Push** (PushSubscription, RFC 8291 encryption and RFC 8292 VAPID; push URLs must be https on public addresses). **Tasks** (TaskList and Task, kept as CalDAV VTODOs: `start` and `due` are DTSTART and DUE, and patching either to null removes it; one repeat rule as `recurrenceRule` (draft-ietf-jmap-tasks) or RFC 8984 `recurrenceRules`; per-occurrence changes in `recurrenceOverrides`, keyed by DTSTART or, without one, DUE, with `progress` and JSON Pointer keys such as `alerts/a1/acknowledged`; Picacho's waiting state `pinal.tech:waiting` is `X-PICACHO-TASK-STATUS:WAITING` over CalDAV; alerts carry RFC 9074 ACKNOWLEDGED as `acknowledged`, on events too, and are keyed by their VALARM's UID; a changed occurrence keeps the iCalendar properties of its own that JSON doesn't describe; time zones nothing uses any more are dropped; JMAP writes are held to `dav.max_resource_bytes` like CalDAV PUTs, as `tooLarge`), **notifications** (ShareNotification, CalendarEventNotification, TaskNotification), calendar, task list and address book **shareWith** (set whole, also when the collection is created, or one person at a time with `shareWith/<principalId>` and `shareWith/<principalId>/<right>` patches, RFC 8620 §5.3; a grant is free/busy, read or read-write, so turning one right of a level off takes that level away; rights a grant can't give as asked, such as `mayWriteOwn` or `mayRSVP` without `mayWriteAll`, `mayShare` or `mayDelete`, are refused with `invalidProperties` instead of being widened or dropped; collection creates and updates likewise refuse unknown properties, and server-set ones such as `id`, `myRights` or `isDefault` unless sent as they are, instead of ignoring them, and malformed JSON Pointers are `invalidPatch`), **masked email** addresses (`https://www.fastmail.com/dev/maskedemail`, aliases whose state decides their mail: pending and enabled deliver, disabled goes to Junk, deleted is refused) and **S/MIME verification** (RFC 9219: `smimeStatus` and its filters; signers are trusted through the system certificate bundle plus `[smime] trust_anchors`; with `security.smime_revocation` their certificates are checked for revocation by CRL (and with `security.smime_ocsp` by OCSP where they name none, or none can be had), and `security.smime_revocation_required` also fails those that can't be checked). **JMAP for Calendars and Contacts** (Calendar, CalendarEvent, AddressBook, ContactCard: get/set/changes/query/queryChanges/copy, CalendarEvent/parse, CalendarPreferences (get/set, and a changes the draft lacks, from draft-ietf-jmap-calendars-09: the default calendar and identity, the same ones as `isDefault`), ParticipantIdentity (get/set/changes: one's own address, aliases and +tags, the default organizing new events and answering invitations); an event, task or card bound into several collections is one object whose `calendarIds`, `taskListIds` or `addressBookIds` name them all, and setting several binds it into each, keeping its id) and **Principals** (RFC 9670: get/query/set, getAvailability with `principals:availability`, by the scheduling outbox's rules and through the same code, so overlapping busy periods of one kind are merged: floating times are read in each calendar's time zone, and with `dav.free_busy_lookup` off, Principal/get, Principal/query and getAvailability still reach the people who shared a calendar with the caller, while sharing is on) work on the same data CalDAV and CardDAV serve: JSCalendar/JSContact are converted to and from iCalendar/vCard, and a JMAP change keeps what the iCalendar or vCard held that JSON doesn't describe. Cards are JSContact 2.0 (RFC 9982; 1.0 is taken too), so a vCard without a UID has no `uid`. vCard pronunciations (RFC 9554 `PHONETIC` and `SCRIPT` lines, paired with the name or address by `ALTID`) are JSContact's `phonetic` name and address components with `phoneticSystem` and `phoneticScript` (RFC 9555), and are never read as names or addresses of their own. vCard 3.0 cards, which have no `PHONETIC`, keep all of it in `X-PHONETIC-N` and `X-PHONETIC-ADR` lines (system and script as `X-PHONETIC` and `X-SCRIPT`, the address paired by `X-ALTID`) next to Apple's `X-PHONETIC-FIRST-NAME`/`-MIDDLE-NAME`/`-LAST-NAME`; where another app changed or removed one of Apple's lines since, it wins. An organization's pronunciation (`ORG;PHONETIC`, Apple's `X-PHONETIC-ORG`), which JSContact has no property for, is the vendor properties `pinal.tech:phonetic` (on the organization and its units), `pinal.tech:phoneticSystem` and `pinal.tech:phoneticScript`; a change that leaves them out keeps the card's own while the organization is the same. `TITLE` and `ROLE` are `titles` (a title in the organization's vCard group has its `organizationId`, and a title linked to the organization is written into a group with it), and `NICKNAME` is `nicknames`. Other languages' versions of the name, titles, addresses, organization, note and nicknames (lines with `LANGUAGE` sharing the main line's `ALTID`, RFC 6350 §5.1 and §5.4) are `localizations`, read as patches by field (`name/full`, `titles/t1/name`, as in RFC 9553 §2.7.1) and written from patches by path or whole (null removes a language); each is the line the patched value gives, after its main line, with that line's `ALTID` (given one where it had none). Patches of other properties, which a vCard has no language versions of, aren't kept, and vCard 3.0 cards (one name, no `ALTID`) don't get localizations. vCard groups (RFC 6350 §3.3, `item1.EMAIL`) are read as the property, everywhere a card is read, and Apple's `X-ABLabel` in a group is the `label` of the email, phone, online service or link in it; a line written with a label goes in a group of its own (`itemN`), keeping the group it had where the line and label are unchanged, and labels and Apple's other group lines (`X-ABADR`) whose line is gone are removed. jCard and xCard carry groups as RFC 7095's `group` parameter and RFC 6351's `<group name>` element. A full name marked `DERIVED=TRUE` is left out of `name` (readers derive it from the components); a change that leaves `full` out keeps the card's own derivation while the name is unchanged, else writes the derived name as `FN;DERIVED=TRUE`. Other derived lines (emails, phones, addresses, organization, note, pronouns, online services, languages, links) carry `"vCardParams": {"derived": "true"}`, and stay derived while their value is unchanged. A new card is written as vCard 4.0 when it has what 4.0 says in its own terms (pronunciations beyond Apple's three name lines, address and organization pronunciations, derived values, other languages' names), else as 3.0. Calendar/set, TaskList/set and AddressBook/set write every writable collection property to the CalDAV/CardDAV collection, where both protocols read it: `name`, `description`, `color`, `sortOrder`, `timeZone` (`calendar-timezone` and `calendar-timezone-id`), `includeInAvailability` (`schedule-calendar-transp`: `none` is transparent; `all` and `attending` are opaque, and `attending` leaves invitations not accepted out of free/busy and getAvailability), `defaultAlertsWithTime`/`defaultAlertsWithoutTime` (the `default-alarm-*` properties, VEVENT ones for calendars and VTODO ones for task lists; alert ids are kept in `X-JMAP-ID`), and `isSubscribed` and `isVisible` (no DAV counterpart: each person's own choice, kept per principal, so changing them doesn't change the calendar's ctag or what anyone else sees). `isDefault` is the calendar invitations go to (the inbox's `schedule-default-calendar-URL`), and for task lists and address books one noted on their home; `onSuccessSetIsDefault` chooses it (once every create, update and destroy in the call succeeded), and without a choice it's the calendar or address book made with the account, not whichever sorts first. Objects created without `calendarIds`/`taskListIds`/`addressBookIds` go to the default, and a change of default shows up in `/changes` for both collections. Events and tasks with `useDefaultAlerts: true` (kept as `X-JMAP-USEDEFAULTALERTS`) carry their calendar's default alarms, with or without a time of day as they start, marked `X-JMAP-DEFAULT-ALARM` so CalDAV clients see the alarms that apply and JMAP doesn't count them as the event's own `alerts`; while it's on the event's own alerts are dropped; when the defaults change, over JMAP or PROPPATCH, those events are rewritten with the new ones. They can be patched by path, such as `defaultAlertsWithTime/<id>`, and null sets a property back to its default. Values of the wrong type or out of range (an unknown time zone, an invalid alert, more than 32 default alerts) fail with `invalidProperties` naming the properties, and nothing is changed. Calendars are the CalDAV calendars that take VEVENTs and task lists those that take VTODOs; VJOURNAL-only calendars and VJOURNAL objects (notes) stay CalDAV-only, out of every JMAP listing and change log. Scheduling messages in the inbox aren't CalendarEvents either. The JMAP change log follows DAV MOVE and REBIND: a moved calendar or address book is a new one (its old id is destroyed), and an object moved to where it is no longer an event (a VTODO-only list) is destroyed as one. Contacts keep keys, personal information, calendars, directories, keywords, relations, logos and sounds (RFC 9555); vCard lines JSContact has no property for are `vCardProps`, and JSContact without a vCard line is kept in JSPROP lines. The order and separators of name and address components are kept as JSCOMPS (RFC 9555), or X-JSCOMPS on vCard 3.0, and dropped when another app's change no longer fits them. On a vCard 3.0 card, address and name parts 3.0 has no fields for are kept beside ADR and N (X-JSCONTACT-ADR, X-JSCONTACT-N), each part as long as another app leaves its field's text alone. Where an app saves the card without these lines, the server keeps those still true beside the card (not for zero-access accounts) for JMAP; CardDAV gives the card back as it was sent. `CalendarEvent/query` expands recurrences (`expandRecurrences`, up to 400 days, with `timeZone`): each occurrence has an id that `/get`, `/set` and `/copy` take, and changing or destroying one is an override on its series; `CalendarEvent/queryChanges` follows an expanded query by comparing it with the results the server remembers, or, once those are forgotten, with their hash in the query state. **Files** (FileNode, draft-ietf-jmap-filenode-22: get/set/copy/query/changes/queryChanges) are the ones WebDAV serves, with its quota and locks; the identity provider's access tokens don't reach them, as it has no scope for files. It also has symbolic links (kept, never followed), direct writes at `webWriteUrlTemplate`: `PUT` the whole content, or `PATCH` it with a unified diff (`text/x-diff`), which applies exactly or not at all (`If-Match` with the blob id, `Repr-Digest`/`Content-Digest` with SHA-256 or SHA-512), and, with `dav.file_sharing` on, folders shared with `shareWith`: people they're shared with find them in the owner's account. Each account in the session names its owner (`principals:owner`, RFC 9670), whom Principal/get always finds. Requests of one call can go to `apiUrlRest` (draft-ietf-jmap-rest-00); the server's name and version are in `backendinfo`, and requests using `debug` get `logs` of what was refused and how long it took (an error inside the server carries a reference that's also in the server log) (draft-ietf-jmap-portability-extensions-01). Session at `/.well-known/jmap`.
- **Admin REST API** at `/api/v1` with an OpenAPI 3.1 document: accounts, domains, aliases, Send As / Send on Behalf grants, queue and settings, authenticated with scoped API tokens. The same tokens work as **app passwords** for IMAP/SMTP (`mail` scope) and for JMAP (`jmap` scope).
- **SMTP** inbound (port 25) with SPF/DKIM/DMARC and **BIMI** verification, DNSBL and reverse-DNS checks, and authenticated submission (587 STARTTLS, 465 TLS) with DKIM signing (RSA, and Ed25519 under a selector of its own, RFC 8463; `List-Unsubscribe` fields are signed for one-click unsubscribe, RFC 8058), sender-ownership enforcement and per-user rate limits. Signed mail names an address for spam complaints (`CFBL-Address`, RFC 9477: `abuse@<domain>`, or as `delivery.cfbl_local_part` says) where that address takes mail. Submissions can be **held and sent later** (FUTURERELEASE, RFC 4865: `HOLDFOR`/`HOLDUNTIL`, up to `limits.max_hold_days`, 31 by default), even to local recipients; held messages show up as pending JMAP submissions and can be canceled. EHLO advertises `LIMITS RCPTMAX` (RFC 9422), **BURL imap** (RFC 4468: send a message straight from an IMAP mailbox with a URLAUTH `submit+` URL), BINARYMIME, **DELIVERBY** (RFC 2852: past its deadline, mail is returned (`R`) or reported late and still tried (`N`), `T` reports each relay, and BY= is passed on), **MT-PRIORITY** (RFC 6710), **SUBMITTER** (RFC 4405), **CONPERM** (RFC 4141), **RRVS** (RFC 7293: mail is refused when the mailbox or alias was created after the time the sender last knew it to be valid), **MTRK** with a message tracking server (RFC 3885, RFC 3887 MTQP on `listen.mtqp`), **ETRN** (RFC 1985) and **ODMR** (RFC 2645: domains in `odmr` mode hold their mail until an account listed in the domain's `transport` collects it with ATRN on `listen.odmr`). These are passed on to the next server when it supports them. SMTP relays get DSN and DELIVERBY. Aliases and forwarding keep NOTIFY and ORCPT (RFC 3461 §5.2.7), but a request for a success report is answered here with `relayed` or `expanded`, so it doesn't show where the mail went. Mail held for relay peers and ODMR keeps its DSN, DELIVERBY and REQUIRETLS parameters, and its deliver-by time runs on while it waits. **NO-SOLICITING** (RFC 3865): mail from other servers, Cloudflare's included, whose `SOLICIT=` or `Solicitation:` field names a class in the live setting `security.no_soliciting` is refused (`550 5.7.1 … SOLICIT=<class>`); no class is refused by default, `Received` notes the classes, and they go on to the next server, SMTP relays included. A relay link's downstream tells its upstream which classes it refuses, and the upstream refuses them for it, also when the mail is sent over JMAP or by another peer. Local delivery adds `Delivered-To` and stops forwarding loops.
- **SCRAM-SHA-256** (RFC 7677), SHA-1 and SHA-512 for IMAP, SMTP, POP3 and ManageSieve, each also as -PLUS, bound by `tls-exporter` (RFC 9266: TLS 1.3, one sign-in per connection) or `tls-server-end-point`. Passwords are prepared as RFC 8265 says; SASLprep's form signs in too, and older passwords work as typed. Keys are derived when a password or app password is set and at each plaintext sign-in. Live setting `security.scram`: `on`, `off`, or `auto` (the default), which offers SCRAM only once every password and app password has keys, no LDAP directory checks mail passwords and no account is zero-access. The Picacho app always picks SCRAM when it's offered.
- **Client certificates** with `[tls] client_ca`: IMAP, POP3, SMTP submission and ManageSieve ask for a TLS client certificate (without requiring one) and offer SASL EXTERNAL (RFC 4422), and so does the HTTPS listener (`[web] tls`, unless `[web] client_certificates = false`) for **JMAP, CalDAV, CardDAV and WebDAV**. A certificate the CAs verify signs in as the account it names (a subjectAltName rfc822Name, the subject's emailAddress, or a common name that is an address): over HTTP with no `Authorization` header, or with HTTP Basic naming the account and an empty password when it names several. The Pinal REST API (`/v1/mail/*`) takes it too. Requests other sites make (`Sec-Fetch-Site` other than `same-origin`/`none`, or a foreign `Origin`) can't use it; a password or token sent with it is used as usual. **Revocation**: `[tls] client_crl` lists CRL files (re-read when they change) or http(s) URLs (downloaded hourly, kept in the data directory); revoked certificates are refused in the handshake, and `client_crl_required` refuses certificates from CAs without a current CRL. **Behind a reverse proxy** that ends TLS, `[web] client_cert_header` names the header carrying the client's certificate (nginx `$ssl_client_escaped_cert`, Apache, HAProxy, Traefik, Envoy XFCC); it's taken only from `trusted_proxies`, verified again against `client_ca` and its CRLs, and stripped from every other request.
- **Kerberos sign-in** (SASL GSSAPI, RFC 4752) for IMAP, SMTP, POP3 and ManageSieve with `[kerberos]` in config.toml (keytab, realm, mailbox domain). The system's GSS-API library is loaded at run time, so builds need no Kerberos headers. `user@REALM` signs in to `user@<domain>`; service and admin principals never sign in.
- **POP3** (RFC 1939) with CAPA, STLS, SASL (PLAIN, XOAUTH2, OAUTHBEARER, GSSAPI), UIDL, TOP, RESP-CODES, UTF8 with USER (UTF-8 names and passwords) and LANG, off unless `listen.pop3`/`listen.pop3s` are set. Sessions see the inbox as of sign-in; DELE removes only once QUIT confirms.
- **Encryption at rest to the owner's key** (Pinal Mail's zero-access encryption): give an account an OpenPGP public key (account page, `PUT /api/v1/me/encryption`, or `encryption_key` when an admin creates or updates the account) and mail delivered to it is stored as PGP/MIME, its headers outside and its body encrypted to that key (SEIPD, AES-256, uncompressed), the format the Picacho app opens. Filters run first; mail its sender already encrypted is kept as it came; what the owner files themselves (drafts, sent copies) isn't encrypted. The server can't read encrypted mail, so body search doesn't find it. These keys are also published in a **Web Key Directory** (`/.well-known/openpgpkey`, direct and advanced on `openpgpkey.<domain>`), so mail apps find them; each address gets only its own User IDs, and `[web] wkd = false` turns it off.
- **Delivery**: direct MX, any number of SMTP relays (SES, SendGrid, Mailgun, Postmark, Resend, Brevo, Google Workspace, …), **Cloudflare Email Service** (`kind = "cloudflare"`: SMTP with an API token, trimmed to the headers Cloudflare accepts, 50 recipients per session), HTTP webhooks with HMAC signatures, per-domain routing rules, retries with backoff, bounces (DSNs, signed by the domain the host name is in).
- **Receiving modes per domain**: local mailboxes, forward everything to another SMTP server (gateway / backup MX), or POST to a webhook. Aliases, catch-alls, plus-addressing and per-account forwarding (with SRS so SPF still passes).
- **Storage**: SQLite or PostgreSQL for metadata; local disk, any S3-compatible store, or the database for messages; optional separate store for large attachments (deduplicated across all mailboxes); live settings in the database or a TOML file; optional AES-256-GCM encryption at rest.
- **Web console**: onboarding wizard; navigation grouped into Mail (domains with DNS records and live checks, accounts, aliases), Delivery (queue, routing & relays) and Server (security, storage & limits, **Configuration**, **API & tokens**, activity); a ⌘K/Ctrl+K command palette to jump to any page, account, domain or alias; light/dark themes and Picacho's accent colors.
- **Single sign-on (OpenID Connect)** for everyone who uses the console, administrators and mailbox users alike. Identities are linked by issuer + subject; mailboxes can be created on first sign-in, and an admin-groups claim decides who's an administrator. Password sign-in can be turned off (break-glass: `PICACHO_ALLOW_PASSWORD_LOGIN=1`), separately for the console and for mail apps.
- **Access tokens from your identity provider** (e.g. Pinal Accounts): Picacho issues no OAuth tokens of its own. Apps get JWT access tokens from the provider (which shows the consent screen and lists connected apps) for this server's resource identifier; Picacho verifies them against the provider's JWKS and maps capability scopes (`mail.read`, `mail.send`, `calendar.write`, `files.read`, …) onto IMAP, SMTP, JMAP, CalDAV, CardDAV, ManageSieve and the REST APIs. They work as Bearer tokens and with IMAP/SMTP `XOAUTH2`/`OAUTHBEARER`; **DPoP**-bound tokens (RFC 9449) are taken over HTTP with a proof from their key, and refused without one, IMAP and SMTP included; with `auth.oidc.dpop_nonce` (off by default, since apps without nonce support can't connect) proofs must carry this server's nonce, which changes every five minutes; protected-resource metadata (RFC 9728) is at `/.well-known/oauth-protected-resource`, with the resource identifier's path after it if it has one, and 401 answers from JMAP, CalDAV and CardDAV name it in a `Bearer` challenge next to `Basic` (for WebDAV files and the OCS share API with their scopes, `files.read`, `files.write` and `files.share`, which the metadata leaves out: apps ask for all it lists, and a provider may refuse one it doesn't know). The provider's own authorization server metadata is also served here, on the HTTPS listener, at `/.well-known/oauth-authorization-server` (RFC 8414) and `/.well-known/openid-configuration`, for apps that look for OAuth sign-in on the server they sync with (JMAP clients such as Picacho). It is the provider's document as published, issuer included, fetched from `{issuer}/.well-known/openid-configuration` and kept for an hour; while the provider can't be reached these paths answer 503. Apps that require the issuer to be the server's own origin (as RFC 8414 §3.3 does) accept it only when the provider is served on the same origin as this server.
- **Branding**: name, logo, accent color, sign-in message and support links, applied to the console, sign-in and consent pages.
- **Delivery security**: outbound MX delivery honors **MTA-STS** (RFC 8461) and **DANE** (RFC 7672, DNSSEC-validated TLSA), sends **SMTP TLS reports** (RFC 8460), and supports **REQUIRETLS** (RFC 8689), **DSN** (RFC 3461/3464: success, delay, failure, relayed), **CHUNKING/BDAT**, PIPELINING and SMTPUTF8. Forwarded mail is **ARC-sealed**; inbound ARC is verified. **DMARC aggregate reports** (RFC 9990) are sent daily to domains that ask, one for each policy domain; other organizations get them only if their DNS agrees. **DMARC failure reports** (RFC 9991, `reports.send_dmarc_failures`, off by default) tell a domain's `ruf` addresses about mail that failed DMARC: the results and a redacted header, never the body. They're rate-limited, signed, and never sent about mail for zero-access accounts. Mail that passed by SPF or DKIM alone is reported too, as `fo=` asks, with `reports.send_partial_dmarc_failures` (off by default). Failures of mail for a relay peer are reported once the peer agrees. Incoming DMARC (RFC 7489 and 9990) and TLS reports are parsed for the console. **ACME** (Let's Encrypt, HTTP-01) issues and renews certificates; every listener picks up new certificates without a restart. Our own MTA-STS policy is served at `mta-sts.<domain>`.
- **Content filtering**: a built-in scorer (authentication results, rDNS/HELO, score-only DNSBLs, URI block lists, header heuristics, link/display mismatches, custom regex rules, sender allow/block lists), a **Bayesian classifier** trained when people move mail into or out of Junk (IMAP and JMAP, `$junk`/`$notjunk`), blocked attachment types (also inside zips), optional **rspamd** and **ClamAV** (clamd), and **greylisting**. Junk and reject thresholds; `X-Spam-*` headers.
- **Sieve** (RFC 5228) with fileinto, reject/ereject, envelope, imap4flags, body, variables, vacation (+seconds), relational, subaddress, copy, regex, date, index, mailbox, spamtest/virustest, include, encoded-character, mailboxid (RFC 9042), extlists (RFC 6134: `:list` with the address books, `:addrbook:default`), enotify by mail (RFC 5435, 5436), redirect-dsn (RFC 6009), processcalendar (RFC 9671: only mail whose sender is verified, and changes only from an event's own organizer), special-use (RFC 8579: `fileinto :specialuse`) and fcc (RFC 8580: a copy of each vacation reply filed with `:fcc`) and snooze (draft-ietf-extra-email-snooze-00: mail waits in the snoozed folder until the next of the given times, on given weekdays, in a given time zone, UTC without one; its folder is looked for, or made with `:create`, when the mail comes back), ihave (RFC 5463), editheader (RFC 5293: Received, Auto-Submitted and Delivered-To can't be deleted; in IMAPSIEVE, changes go with copies, redirects and snoozed copies only), duplicate (RFC 7352: ids are kept as hashes, for a week or as `:seconds` says, 90 days at most; not in IMAPSIEVE), mboxmetadata and servermetadata (RFC 5490), mime and foreverypart (RFC 5703) (with the live setting `sieve.foreverypart_message`, a multipart message is visited itself before its parts, as in Dovecot) with extracttext, replace and enclose (`redirect`, `notify` and `vacation` use the message from before `enclose`; `replace :subject` and `:from` keep the old fields as `Original-Subject` and `Original-From`, which editheader can't touch), convert (RFC 6558: what IMAP CONVERT can do, as an action and a test), managed over **ManageSieve** (RFC 5804, port 4190), **JMAP SieveScript** (RFC 9661) or the account API. **Vacation replies** (JMAP VacationResponse) follow RFC 5230's rules (no replies to lists, bulk or auto-submitted mail; once per sender per period).
- **Keywords set at delivery** (RFC 9979, `src/keywords.rs`): `$hasattachment` or `$hasnoattachment`, as JMAP's `hasAttachment` says (neither for mail encrypted at rest); `$canunsubscribe` where a passing DKIM signature covers all of a one-click unsubscribe (RFC 8058), and the mail isn't junk and doesn't fail DMARC; `$maskedemail` for mail to a masked address; `$autosent` on the copy `:fcc` files of a vacation reply; `$imported` for account import and IMAP migration; and `$istrusted` for this server's delivery reports on mail the person sent signed in, and for mail sent signed in by an address in the live setting `security.trusted_senders` (none by default), never for mail that only passes SPF, DKIM or DMARC. Scripts and senders can't set or remove these; people can, in their mail app.
- **Built for the Picacho app**: `tests/client_extensions.rs`, `tests/app_requests.rs` and `tests/app_parity.rs` check the extensions the way the app uses them (its `docs/SYNCHRONIZATION.md`). What it can use and this server doesn't have is under *Known limits*.
- **IMAP extras**: **ACL** (RFC 4314) with shared folders under `Shared/<owner>/…` and negative entries (`-identifier`, RFC 4314 §2: rights taken away from someone, subtracted from what their positive entries and `anyone`/`authenticated` grant; they never restrict the owner), **METADATA** (RFC 5464), **COMPRESS=DEFLATE** (RFC 4978), and a **full-text index** (SQLite FTS5 trigram or PostgreSQL pg_trgm) that narrows IMAP SEARCH BODY/HEADER and JMAP `body`/`text` filters without changing results (messages not indexed yet are read in full; on SQLite, terms shorter than three characters scan the indexed text instead of the trigram index).
- **WebDAV, CalDAV, CardDAV** at `/dav/`, with changes to collections pushed over Web Push (WebDAV Push, draft-bitfire-webdav-push): files, calendars (recurrence expansion with RDATE and EXRULE and rules in other calendar systems at every frequency (RSCALE and SKIP, RFC 7529), time-range and free-busy queries, calendar-query filters on RFC 9073 PARTICIPANT, VLOCATION and VRESOURCE components (inside VEVENT and VTODO, and VLOCATION and VRESOURCE inside PARTICIPANT) and on when a VALARM goes off, floating times and all-day dates in the calendar's zone (or the query's), **Windows time zone names** (the TZIDs Outlook and Exchange write, such as `AUS Eastern Standard Time`) read as IANA zones through the full CLDR `windowsZones` table plus older Windows names, the same table Picacho clients use, and Windows display names such as `(UTC-05:00) Eastern Time (US & Canada)` (translated ones by the city they list, checked against their offset), for recurrence, time-range and free-busy evaluation, JMAP and the time-zone service; a TZID the name alone doesn't settle (Outlook's `Customized Time Zone`, a vendor's own name) or a Windows name whose attached rules differ from its CLDR zone is read by the object's own **VTIMEZONE rules**: as the IANA zone with the same offsets where there is one, else evaluated exactly as written (recurrence is expanded in its wall-clock time, gaps and overlaps per RFC 5545), with JMAP showing the exact instants in the closest IANA zone and keeping the TZID on edits; IANA TZIDs are taken as named, as clients send them with truncated VTIMEZONEs; such VTIMEZONEs are kept under `CalDAV-Timezones: F`, and a collection's own `calendar-timezone` is applied to floating times the same way, **free/busy lookups of other people through the scheduling outbox** (RFC 6638: busy times only, `dav.free_busy_lookup`; off, only of people who shared a calendar with you, while `dav.sharing` is on; requests in iCalendar, jCal or xCal, answered in the form `Accept` prefers among the three, else the request's own)), **server-side scheduling** (RFC 6638 `calendar-auto-schedule`, off unless `dav.server_scheduling` is on: saving or deleting an event with guests sends invitations, updates, cancellations and answers, into the scheduling inbox and calendars of people here and by iMIP email from the organizer's address to everyone else, with SCHEDULE-STATUS, `Schedule-Reply: F` and SCHEDULE-AGENT=CLIENT; JMAP `sendSchedulingMessages` does the same) and **managed attachments** (RFC 8607: files attached to events kept by the server, `max-attachment-size`/`max-attachments-per-resource`)) and address books; sync-collection, ctag, quotas, locks, extended MKCOL. **Invitations** (draft-pot-webdav-resource-sharing-04, with `dav.sharing`): an owner POSTs `share-resource`, the person finds the invitation in their `notification-URL` and accepts or declines it, and `DAV:invite` shows the owner who did; the owner also gets a `share-reply-notification` with each answer, kept 30 days; JMAP shows both in a capability of this server's own (`https://pinal.tech/jmap/share-invitations`, `docs/JMAP-INVITATIONS.md`), as it has no standard for them. With the live setting `dav.ask_before_sharing` (off by default), new calendar and address book shares made with the ACL method or JMAP `shareWith` are invitations too: ACL answers 202, and `shareWith` lists people once they accept; deleting a shared calendar or address book leaves it. **Order** (RFC 3648): ORDERPATCH and `Position` arrange calendars and address books, with the same numbers as Apple's `calendar-order` and JMAP's `sortOrder`. **Sharing** with the WebDAV ACL method (RFC 3744; live setting `dav.sharing`, on by default): read, read-write or free/busy grants per calendar or address book; sharees find shared collections through their own home set, and `acl`, `current-user-privilege-set` and `acl-principal-prop-set` show the grants. **Shared folders** (off by default: live setting `dav.file_sharing`; files copied or moved between two people's folders in one step count against the owner of the place they go to, and shares, public links and locks stay behind; COPY counts against the quota before anything is replaced (507), and a Destination on another server is refused (502), so behind a proxy pass Host on, send `X-Forwarded-Host` or set `web.public_url`; with the groups an administrator lists in `dav.file_sharing_groups`, whoever is in one at the time of a request has access, counting groups set on accounts here, LDAP's with `dav.file_sharing_ldap_groups` (asked when someone reaches for shared folders, at most 5 minutes old) and single sign-on's with `dav.file_sharing_sso_hours` (as the provider last said, for that many hours)): owners let others here read, or read and change, a folder of their files, with the ACL method or JMAP `shareWith`. A grant holds for everything in the folder. Sharees reach it at the owner's address (`/dav/files/<owner>/…`, listed in `/dav/files/`), see only the names of the folders above it, and use the owner's quota. Deleting the shared folder itself over WebDAV only leaves the share; over JMAP, someone who may write may also rename or destroy it. Zero-access accounts' shared calendars and address books show in calendar and contacts apps with `dav.zero_access_sharing` (off by default), while both people use Open mode. **Calendar delegates** (caldav-proxy): the people in an account's `calendar-proxy-read` and `calendar-proxy-write` groups reach all its calendars, over JMAP too; only the owner changes the groups. With the live setting `dav.delegates_manage_calendars` (off by default), those in the write group may also make, delete and share the owner's calendars, over CalDAV and JMAP, but not share them with themselves; over CalDAV they rename them and set the description and time zone too (over JMAP the description only, the rest being their own there), and the color and order they set are their own. `calendar-user-address-set` lists aliases, the preferred address first, to the person and those they share with; masked addresses are shown, and answer lookups, only to their owner. **Schedule-Tag** and `If-Schedule-Tag-Match`, `Prefer: return=minimal`/`return=representation` (on PUT and add-member POSTs, with `Preference-Applied`)/`depth-noroot` (RFC 8144), **add-member** (RFC 5995), **bindings** (RFC 5842: BIND, UNBIND and REBIND, so one event can be in several calendars at once and a change through any of them is seen in all; `DAV:resource-id` and `DAV:parent-set` say which addresses are the same resource; a lock on the resource covers all its bindings; REBIND moves a binding keeping its ETag, properties, resource-id and locks; collections aren't bound twice and a resource has at most 64 bindings; JMAP shows a bound event once, with every calendar it's in in `calendarIds`; an attendee is only told an event was cancelled when its last binding goes, including when a whole calendar is deleted, which cancels the meetings only it held; account exports keep a file per binding plus `dav/.bindings.json`, which an import here uses to bind them again), **jCal, xCal, jCard and xCard** in and out (PUT, GET, REPORT and scheduling outbox POSTs), a **time-zone service** (RFC 7808 at `/.well-known/timezone`, and RFC 7809 timezones by reference: `CalDAV-Timezones: F`, `calendar-timezone-id`, and standard VTIMEZONEs added when clients leave them out), **non-Gregorian recurrence** (RFC 7529 RSCALE: Chinese, Hebrew, Islamic and other calendars, through ICU4X) and **working hours** (RFC 7953 `calendar-availability` on the scheduling inbox: and VAVAILABILITY objects stored in calendars, which take them by default and say so in `supported-calendar-component-set`, with `calendar-availability` in the DAV header: time outside them is busy, of each VAVAILABILITY's `BUSYTYPE` (`BUSY-UNAVAILABLE` by default), in free-busy-query REPORTs on a calendar, the calendar home or one object, in outbox lookups and in JMAP getAvailability. All of them are combined by RFC 7953 §4 and §5: a stronger `PRIORITY`, such as a trip or a Saturday of work, overrides weaker ones where it covers the time; of one `PRIORITY`, BUSY > BUSY-UNAVAILABLE > BUSY-TENTATIVE where they overlap and time any of them has available stays free; `RECURRENCE-ID` overrides move single AVAILABLE instances. Calendar queries take time ranges on VAVAILABILITY and AVAILABLE (§7.2.2), and what's stored is checked: DATE-TIMEs only, `DURATION` only with `DTSTART`, `PRIORITY` 0-9, no `BUSYTYPE:FREE`, at most 100 AVAILABLEs. RFC 7953 allows one VAVAILABILITY in `calendar-availability`, but up to 64 are taken, because the Picacho app keeps working hours and their overrides there together). A free-busy-query on the calendar home leaves out calendars marked transparent (`schedule-calendar-transp`), and in calendars set to JMAP `includeInAvailability: "attending"` counts only the events the owner attends. **Default alarms** (draft-daboo-valarm-extensions: `default-alarm-vevent-datetime`, `-vevent-date`, `-vtodo-datetime` and `-vtodo-date`, on calendars and the calendar home) must be VALARMs and are the JMAP default alerts. Property changes made with PROPPATCH show up in JMAP Calendar/changes, TaskList/changes and AddressBook/changes. The scheduling inbox always exists to hold them, even with server scheduling off. A DAV account can be **linked to a mail account** (same sign-in, optional separate DAV password) or **standalone** (own user name and password). Files, calendars and contacts each have their own store (`[storage.dav.*]`).
- **Public file links** (Nextcloud-compatible, off by default: live setting `dav.public_links`, *Calendars & contacts → Settings*): people can share a WebDAV file by a public, read-only, expiring link, so mail apps that put large attachments in a Nextcloud (the Picacho app's *Nextcloud* cloud storage, pointed at this server) send a download link instead. The DAV tree also answers at `/remote.php/dav/` (hrefs, `Location` and `Destination`/`If` headers use whichever address was asked), and links are made with Nextcloud's OCS share API: `POST /ocs/v2.php/apps/files_sharing/api/v1/shares` (form, JSON or query: `path` in the person's files such as `/Mail/report.zip`, `shareType=3`, `permissions=1`, optional `expireDate=YYYY-MM-DD` and `label`) answers with `ocs.data.url`, a `/s/<token>` link that anyone can download (`/s/<token>/download` works too). `GET …/shares` (optionally `path`, with `subfiles=true` for a folder's files) lists links, `GET`/`PUT`/`DELETE …/shares/<id>` shows, changes (`expireDate`, `label`, `password`) and revokes one, and `GET /ocs/v2.php/cloud/capabilities` says whether links are on and how long they last. `/ocs/v1.php/…` works the same with OCS v1 status codes. Answers are XML unless `format=json` or `Accept: application/json`. Every OCS request needs `OCS-APIRequest: true`, so other sites can't use a browser's remembered sign-in. Sign-in is as for DAV; making, changing or revoking links needs a token that may share files (`dav`, not `dav:read`; `files.share` from the identity provider). Every link expires: `dav.link_default_days` (7) when no date is given, at most `dav.link_max_days` (30, plus one day for apps ahead of UTC) ahead, and it works through its expiry date (UTC). A link is to the file, not its path: it follows MOVEs, serves what an overwrite stored, and ends when the file is deleted. With `password` a link asks for one: browsers get a page, apps send it with Basic (any user name), and wrong ones count against the address like a failed sign-in. An empty `password` on `PUT` takes it off. With `dav.public_folder_links` on (off by default) folders can be shared too: `/s/<token>` lists the folder (`?path=/sub`), `/s/<token>/download?path=/sub&files=a.pdf` takes one file and `/s/<token>/download` a zip of at most 10,000 entries and 4 GB. Zero-access accounts can't make links, and a person can have up to 1000 links. Links stop when the setting is turned off or the account is disabled. Tokens are 256-bit random values and only their SHA-256 is stored, so a link's URL is shown only when it is made. With `dav.public_links_kept` (off by default) and storage encryption the token is also kept sealed under a key derived from the storage key, and the share API shows the URL again to sign-ins that may share. Downloads are always attachments (`Content-Disposition` with the file's name, a sandboxing CSP, `no-store`, `noindex`), with ETags, `If-None-Match`/`If-Modified-Since`, single byte ranges and `If-Range`. A wrong token counts against the address like a wrong password. Each address can run 4 downloads at once, and public downloads share 1 GiB of memory (a file takes twice its size while it is sent; when the budget is full, downloads wait up to 30 s and then get `503` with `Retry-After`). Expired links and links to deleted files are pruned daily.
- **Client autoconfiguration**: PACC (draft-ietf-mailmaint-pacc-05, at `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`; the domain's DNS records include its digest, which changes with the listeners, sign-in methods, name and support link; the domain's page checks both records), WebFinger (RFC 7033, names the identity provider for addresses here; see *Access tokens*), Thunderbird autoconfig, Outlook Autodiscover, Apple configuration profiles (`/.well-known/picacho/mobileconfig?email=`, which asks for the password on the device; signed in, *Download profile* on the account page or `POST /api/v1/me/apple-profile` returns `{profile, filename, id}` with a new app password, scopes `mail dav`, installed in it, since Apple's profiles have no OAuth sign-in for IMAP or DAV), `/.well-known/caldav|carddav`, and DNS record suggestions (SRV, MTA-STS, TLS-RPT, TLSA, and optional ones: BIMI for domains with a logo set up, CAA naming the certificate authority in use, CAA for S/MIME (RFC 9495), and OPENPGPKEY (RFC 7929) for the first 20 addresses with a key in the Web Key Directory).
- **Picacho relay link**: run a server where port 25 is blocked and pair it with a public Picacho server over HTTPS. The upstream is MX for the downstream's domains and holds their mail until the downstream pulls it; outbound mail goes out through the upstream. See *Relay link* below. Or **receive through Cloudflare Email Routing**: an Email Worker posts each message, signed, to `/api/inbound/v1/cloudflare`, and Cloudflare's SPF/DKIM/DMARC results are used.
- **Operations**: graceful shutdown (sessions get BYE/421, deliveries finish), Prometheus `/metrics`, `/healthz` and `/readyz`, an **audit log** of every admin and account API change, retention (Trash/Junk/per-folder), a two-pass **orphaned-object sweep**, account **export/import** (zip, Maildir, mbox), **IMAP migration** from another server, and whole-server **backup/restore**.
- **Configuration from the console**: everything in `config.toml` (listeners, TLS certificate, database, message/attachment stores, encryption, live-settings location, process limits, logging, DNS) can be edited as forms or as raw TOML. Saves are validated, keep a `.bak`, write only non-default values, and a "Restart now" button applies them.

## Quick start

A few crates are built with small patches from [Picacho-Patches](https://github.com/pinaltech/Picacho-Patches) (`[patch.crates-io]` in `Cargo.toml`). For now Cargo takes them from a checkout next to this one, `../Picacho-Patches`, on a branch with `mail-auth` 0.17.3 and `pgp` 0.23.0.

```bash
cd web && npm ci && npm run build && cd ..
```

The console is built into `web/dist` and embedded in the binary at compile time. `web/dist` isn't committed: without it the server still builds and runs, and the console URL shows how to build it.

```bash
cargo run --release
```

No config file is needed. On start the server prints the console address and a one-time **access key**:

```
  ▲ Picacho Server is not set up yet

  Open the web console to create the admin account:
    http://localhost:8080/setup

  Access key:  Q83CC-6P2E5-V5RJQ-NU8Y7-QT5KZ
  A new key is printed on every start until setup is complete.
```

Open the URL, enter the key, and the wizard walks through:

1. **Storage**: data directory, SQLite or PostgreSQL, where messages and attachments go (local, S3, database), encryption. A **Test** button writes, reads and deletes a probe object; if anything changed, the server restarts into it and setup continues with the same key.
2. **Server**: host name and mail domain.
3. **Sign-in**: email and password, or single sign-on (shows the redirect URI to register, checks the provider), and whether passwords stay allowed.
4. **Outgoing mail**: direct delivery or a relay.
5. **Administrator**: with SSO, "Create and sign in with …" links your identity to the admin mailbox, so no password account is ever created.

The key is required, checked in constant time, rate-limited, and invalid after setup.

Ports below 1024 need root or `CAP_NET_BIND_SERVICE`; for local work use the bundled dev config:

```bash
cargo run -- --config config.dev.toml
```

## Configuration

`config.toml` has **no required fields**. Everything is optional and documented in [config.example.toml](config.example.toml): listeners, TLS certificate, where the database / messages / attachments / live settings go, encryption, logging and process limits. It can be edited from the console (Server → Configuration) and applied with a restart button. Things a postmaster changes day to day (relays, routes, retry policy, security policy, size limits, quotas) live in **live settings**, which apply immediately without a restart.

Examples:

```toml
# Everything on one machine (the default)
[storage]
data_dir = "/var/lib/picacho"
encrypt = true

# PostgreSQL + S3, attachments split out to a cheaper bucket
[storage.database]
kind = "postgres"
url_file = "/run/secrets/db-url"

[storage.messages]
kind = "s3"
s3 = { bucket = "mail", region = "eu-central-1" }

[storage.attachments]
kind = "s3"
threshold_bytes = 65536
s3 = { bucket = "mail-attachments", region = "eu-central-1" }

[storage.settings]
kind = "file"
path = "/etc/picacho/live.toml"
```

CLI:

```bash
picacho-server --config /etc/picacho/config.toml        # serve (default)
picacho-server --config /etc/picacho/config.toml check-config
echo 'New-Passphrase-123' | picacho-server passwd alex@example.com
picacho-server backup /var/backups/picacho          # database (JSON lines) + every stored object
picacho-server restore /var/backups/picacho         # into an empty data directory/database
picacho-server export alex@example.com alex.zip     # mail, filters, vacation, calendars, contacts, files
picacho-server import alex@example.com old.mbox --folder Archive   # also export zips and zipped Maildirs
picacho-server renew-cert                           # ACME now
```

## APIs

**REST** — create a token with the `admin` scope under API & tokens, then:

```bash
curl -H "Authorization: Bearer $TOKEN" https://mail.example.com:8080/api/v1/accounts
```

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"email":"sam@example.com","password":"A-long-passphrase","quota_mb":2048}' https://mail.example.com:8080/api/v1/accounts
```

Accounts are addressed by id or email (`/api/v1/accounts/sam@example.com`), domains by id or name. The full specification is served at `/api/v1/openapi.json`.

**JMAP** — point a client at `https://mail.example.com:8080/.well-known/jmap` and sign in with the account password, an app password, or a Bearer token with the `jmap` scope, or one from the identity provider for mail, calendars, contacts or files. Each email belongs to exactly one mailbox (`maxMailboxesPerEmail: 1`), mirroring IMAP folders.

**Access tokens** — turn on *Sign-in & access → Access for apps* (live settings `auth.oidc.access_tokens` and `auth.oidc.resource`). Apps request the resource identifier from the identity provider (`resource=`; Pinal Accounts adds it for mail, contacts, calendar and files scopes) and send the JWT as a Bearer token. Scopes: `mail.read` (read-only IMAP/JMAP), `mail.read` + `mail.labels` + `mail.compose` (full IMAP/JMAP), `mail.send` (SMTP), `mail.settings` (Sieve, forwarding, vacation), `calendar.read`/`.write` (CalDAV), `contacts.read`/`.write` (CardDAV), `files.read`/`.write` (files over WebDAV and JMAP FileNode), `files.share` (public links, sharing folders with people, and leaving folders others share). `files.share` opens nothing alone: with `files.read` an app can make links to files and share folders to read, and with `files.write` it can also share them for writing. Leaving a shared folder needs both `files.write` and `files.share`. Without `files.share` an app can still list links, and what it writes into a folder or file that is already shared is shared too. Over JMAP, `calendar.*`, `contacts.*` and `files.*` open their own data, with or without `mail.read`. Without it nothing of mail is there: no messages, identities, filters or uploads of mail apps, and states and push don't move when mail comes. Sending needs `mail.send`, and changing filters, automatic replies, identities and masked addresses `mail.settings`, each next to `mail.read`. Apps can never create app passwords, export a mailbox or start migrations. The token's `sub` picks the mailbox it is linked to. Use the address apps reach the server at (`https://mail.example.com`) as the resource identifier: they refuse metadata that names another server. Apps that take metadata only when it names the exact address they asked (RFC 9728 §3.3, read strictly) need *Name each address in its own metadata* (live setting `auth.oidc.endpoint_resources`, off by default): `/dav/`, `/dav/files/`, `/.well-known/jmap` and `/jmap/session` are then resources of their own. Register them at the identity provider first, because apps ask it for them. A token for one opens that endpoint alone. *Let apps nobody registered sign in at the provider* (`auth.oidc.open_clients`, off by default) names the provider in the domains' PACC configuration, for providers that follow draft-ietf-mailmaint-oauth-public. The console lists what the provider needs and checks its metadata.

**WebFinger** — with single sign-on or access tokens on, `https://<domain>/.well-known/webfinger?resource=acct:sam@example.com` names the identity provider's issuer (OpenID Connect Discovery), so apps can offer single sign-on from an address alone. It answers for the active local domains (only those in *allowed domains*, if set), the same for every address, whether or not it exists. Apps ask the mail domain itself, not the mail server's host: point the domain at this server, with a certificate for it, or have its web server send the path on, query included. In nginx: `location = /.well-known/webfinger { add_header Access-Control-Allow-Origin *; return 307 https://mail.example.com$request_uri; }`.

With access tokens on, Thunderbird autoconfig lists `OAuth2` (with an `<oAuth2>` block naming the provider) on every IMAP, POP3 and SMTP entry, TLS and STARTTLS alike, and on the CalDAV and CardDAV entries (DAV takes the same tokens as bearer tokens). When mail apps can't sign in with a password (*Allow local passwords in mail apps* off, live setting `auth.mail_password_login`, and no directory passwords for mail), `password-cleartext` (and `http-basic` on the DAV entries) is left out, so the entries list `OAuth2` alone and the Picacho app sets single sign-on up from them. If no `OAuth2` can be offered (access tokens off, or the provider's metadata unreachable, retried after a minute), `password-cleartext` stays for app passwords. Apple profiles can't use OAuth: with password sign-in off, the open profile tells people to enter an app password, and the one downloaded from the account page carries one.

**Directory (LDAP)** — turn on *Sign-in & access → Directory (LDAP)* (live settings `auth.ldap`) to check passwords against OpenLDAP, Active Directory, FreeIPA, LLDAP or any LDAP server, for the console (`web_login`) and for IMAP, SMTP, JMAP, CalDAV/CardDAV and ManageSieve (`mail_login`). People sign in with their address or directory user name. Picacho either searches with a service account (or anonymously) and then binds as the user, or binds directly with a DN template (`uid={user},ou=people,…` or `{user}@corp.example.com`). The entry's `mail` attribute picks the mailbox. Optionally, mailboxes are created on first sign-in, `admin_groups` set the role and `required_groups` limit who may sign in (groups come from `memberOf` and/or a group search). Use ldaps:// or StartTLS; plain ldap:// is refused unless it's to localhost or you allow it explicitly. When the directory knows a user, its password decides. Accounts it doesn't know, such as a break-glass admin, keep their local password while local passwords are allowed. LDAP works next to single sign-on and access tokens on the same mailbox, so someone can use SSO in the console, their directory password in a desktop mail app and a Pinal token in a mobile app. Successful logins are cached for 5 minutes, and changing any LDAP setting clears the cache. *Test* (`POST /api/admin/ldap/test`) tries unsaved settings and shows what a user resolves to.

**Contact directory** — turn on *Calendars & contacts → Contact directory* (live settings `directory`) to give each person a read-only **Directory** address book: over CardDAV at `/dav/addressbooks/<me>/directory/`, next to their own books, and over JMAP for Contacts as address book `bdir` (cards can be copied into one's own books). Contact search in calendar and contacts apps finds the same people, including those who haven't used calendars or contacts yet. Picacho remembers what each person's directory last held, so contacts apps sync only what changed (people who are no longer visible are removed), and JMAP push (WebSocket and EventSource, which now honors `types=`) announces changes within a few seconds; JMAP reports people who just became visible as created and doesn't mention people who came and went in between. Groups come from the identity provider's groups claim, from LDAP groups, or are set per account in the console (*Accounts → Groups & contact details*). They're stored per source and refreshed at every sign-in; a claim that isn't sent leaves the stored groups alone. Contact details come from claims too: `auth.oidc.profile_claims` maps phone, given/family name, nickname, photo, address, website, birthday, organization, title and department to claim names (standard OIDC claims by default; dotted names such as `attributes.title` reach into objects), and `auth.ldap.profile_attributes` does the same for directory attributes. Picacho asks the userinfo endpoint when a mapped claim isn't in the ID token. A claim that's missing keeps the old value; one that's sent empty clears it. Access tokens that carry these claims update them too: tokens from apps listed in `auth.oidc.token_groups_clients` count like a sign-in, while other apps' tokens (which may carry a filtered groups claim) only add groups and details. Rules decide who sees whom: members of `viewers` see members of `members` (`*` = everyone) with the listed `fields`. Administrators and `full_access_groups` see everyone with every field; anyone else not covered by a rule sees nobody, and the directory is off by default. With Authentik: keep the `groups` claim (Authentik's default `profile` scope sends it), add a scope mapping such as `return {"phone_number": request.user.attributes.get("phone"), "attributes": {"title": request.user.attributes.get("title")}}` to the provider and list its scope under *Scopes*, then add a rule like: *Search only* (`directory.search_only`) tells CardDAV apps to search it instead of downloading it (draft-daboo-carddav-directory-gateway).

```json
{"directory": {"enabled": true, "rules": [
  {"viewers": ["family"], "members": ["family"], "fields": ["name", "email", "phone"]}
]}}
```

so members of `family` see each other's name, email and phone and nobody else, while admins see everyone. *Preview* (`GET /api/admin/directory/preview?account=`) shows exactly what one person would see; `GET`/`PUT /api/admin/accounts/{id}/groups` and `GET /api/admin/accounts/{id}/profile` show and edit groups and synced details. An address book of one's own named `directory`, made before the directory was turned on, takes its place (the preview says so); new ones can't be created under that name.

**Provisioning** — an identity provider creates a linked mailbox with no password, and checks addresses first:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://mail.example.com:8080/api/v1/addresses/sam@example.com
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"email":"sam@example.com","display_name":"Sam","oidc_subject":"<provider sub>"}' \
  https://mail.example.com:8080/api/v1/accounts
```

`PATCH /api/v1/accounts/{id}` with `oidc_subject` relinks (or `""` unlinks). `GET /api/v1/server` returns every endpoint (IMAP, SMTP, JMAP, DAV, REST, resource metadata) for provisioning.

**Pinal Mail REST API** (`/v1/mail`, Bearer access token): `GET /labels`, `GET/POST /messages` (list with `label`, `q`, `limit`, `cursor`; send), `GET/PATCH /messages/{id}` (body; labels, read, starred), `POST /drafts`. It runs on the JMAP engine, so both always agree. Each operation checks its own scope (`mail.metadata`, `mail.read`, `mail.labels`, `mail.compose`, `mail.send`); with only `mail.metadata`, bodies and snippets are left out and searches don't look at bodies.

**Account API** (`/api/v1/me`, an access token with `mail.settings`, an API token with `account` or `account:read`, or a console session): profile and forwarding, addresses, Sieve scripts, vacation reply, app passwords, DAV password and URLs, export and IMAP migration — the things IMAP and JMAP don't cover.

**Send As and Send on Behalf** — an administrator can let an account send as another mailbox on this server (an account, or an alias such as a shared `team@`), under *Accounts → Send as another mailbox* or with `GET`/`POST /api/v1/accounts/{id}/delegations` (`{"address": "team@example.com", "kind": "send_as"}` or `"send_on_behalf"`, optionally `"copy_to_sent": true`; posting a mailbox the account already holds changes the kind, and keeps `copy_to_sent` unless it's given) and `DELETE /api/v1/accounts/{id}/delegations/{grant}`. The `GET` also lists who may send as the account's own address. With **Send As**, the mailbox's address (or a +tag of it) may be in From and in the envelope (SMTP `MAIL FROM`, JMAP `mailFrom`), as if it were the account's own. With **Send on Behalf**, it may only be in From: the message's `Sender` must name the account's own address, and the envelope is the account's, so recipients see "account on behalf of mailbox" and bounces come back to the account (as the Picacho app sends delegated identities). With `copy_to_sent` (*Copy to its Sent* in the console; only for a mailbox that is an account), what the account sends as or on behalf of the mailbox is also filed, read, in that mailbox's Sent folder when it goes out (a held message when it's released, so a canceled one isn't kept), over SMTP, JMAP and the zero-access send alike, and sealed when that mailbox is zero-access. The account's own copy is still its mail app's to keep. Each grant is a built-in JMAP identity (`pinal.tech:delegation` says which kind; its name is the mailbox's), sent on behalf with `mailFrom` defaulting to the account's address; `GET /api/v1/me/addresses` lists them under `delegated`. A grant counts only while its mailbox exists and is enabled, and is removed with the mailbox (or with the account holding it), so an address given to someone new doesn't come with delegates. Granting and revoking show up in Identity/changes. Refusals say `SendAsDenied` or `SendOnBehalfDenied`, as Exchange does, so mail apps can tell the user why.

**API token scopes**: `imap`, `imap:read`, `smtp`, `jmap`, `jmap:read`, `dav`, `dav:read`, `sieve`, `account`, `account:read`, plus `admin`.

**App passwords** — tokens with IMAP/SMTP access are accepted as the password for IMAP and SMTP, so each device can be revoked on its own. Users manage their own from their account page.

## Relay link

On the **public** server, create a peer for the downstream's domains. This makes the public server MX for them and returns a token:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"home","domains":["home.example"]}' https://mx.example.net:8080/api/v1/relay/peers
```

On the **downstream** server, set live settings `relay.upstream = {enabled: true, url: "https://mx.example.net:8080", token: "pmrl_…", inbound: true, outbound: true}`. Point the domain's MX at the public server. The downstream long-polls for inbound mail (only outbound HTTPS is needed) and hands outbound mail to the upstream, which only accepts senders in the peer's domains. Use `kind = "picacho"` transports to route only some domains through an upstream.

### Cloudflare Email Service

**Sending**: add a transport with `kind = "cloudflare"` and a Cloudflare API token with *Email Sending: Edit* as `password` (console: *Routing & relays → Cloudflare*), then route `*` or some domains to it. The sending domains must be onboarded for Email Sending in that Cloudflare account. Mail goes to `smtp.mx.cloudflare.net:465` as `api_token`. Cloudflare signs it with its own DKIM key and sets `Message-ID`, `Date` and `Return-Path`, and it refuses messages with headers outside its allowlist, so this server leaves those out: its own DKIM signature, `Received`, `Bcc` and unknown non-`X-` headers. `User-Agent`, `Autocrypt` and receipt requests are kept as `X-Original-*`. Each message is limited to 50 recipients per session (larger lists are split) and 25 MiB. Cloudflare's Email Service is meant for transactional mail.

**Receiving**: on *Relay link*, choose *Set up the Worker*. This turns on `relay.cloudflare_inbound` with a new secret and shows the Worker script to deploy, with `PICACHO_URL` and the secret `PICACHO_SECRET`. In Cloudflare, enable Email Routing for the domain (it sets the MX records) and send its catch-all rule to the Worker. Each message is POSTed to `/api/inbound/v1/cloudflare` with an HMAC-SHA256 signature over `timestamp.body` (5-minute window). It is delivered like mail from the Internet: recipient checks (only local domains), content filter, Sieve and Junk. SPF/DKIM/DMARC come from the topmost `Authentication-Results: mx.cloudflare.net`, and a DMARC failure goes to Junk when quarantining is on. When the server refuses a message (an unknown user, or spam over the reject score), the Worker rejects it at Cloudflare, which bounces it. If the server can't be reached or answers with an error, the Worker throws and the delivery fails at Cloudflare.
## Zero-access mail (Pinal)

With `[zero_access]` set (see `config.example.toml`), accounts linked to Pinal
Accounts can be **zero-access** (`src/za.rs`): once the person turns on Mail in
the Privacy tab, every arriving message (and the existing mailbox, once) is
sealed to their own mail key. Stored blobs (`z/<account>/…`) are `PZA1`
ciphertext; the message row keeps only a sealed index and keyed hashes of
Message-IDs (threading); full-text indexing and Bayes learning skip them.

- **Private mode:** nothing on the server can open them; IMAP, JMAP and SMTP
  refuse the account's password and tokens with a clear message.
- **Open mode:** standard apps sign in with a Pinal app password. Pinal
  Accounts checks it and returns the keys wrapped by it; they're opened in
  memory, used while the app is connected, re-checked every minute (deleting
  the password or going Private cuts apps off) and dropped when idle.
- **Flags** are kept in the clear, those Sieve scripts set included. So the
  server sets none of its own keywords (RFC 9979) on sealed mail: they would
  tell whether it has attachments, comes from a list or a masked address, or
  is a report. Apps can set `$hasattachment` themselves.
- **Calendars, task lists, notes and contacts** are sealed too (UIDs hashed,
  no readable times, and every calendar object indexed as `VCALENDAR`, so
  whether it's an event, a task or a note isn't readable either), to their
  collection's folder key when it has one (see below); existing ones are
  sealed when the account turns zero-access. CalDAV and CardDAV refuse the
  account in Private mode; in Open mode they work with a Pinal app password.
- **Collection names and colours** (`src/za_collections.rs`): a
  collection's name, colour, description and time zone can be sealed, each
  as a sealed object (`PZD1`, or `PZD2` to the collection's folder key)
  whose plaintext is its text. Apps seal them on the device (`sealedProps`
  on `/v1/dav/za/collections`, `{"name": "<base64url>", …}`; null removes
  one); with `PATCH /v1/dav/za/settings` `{"sealProps": true}` the server
  also seals what arrives in plaintext (older apps, CalDAV and CardDAV in
  Open mode) and what's already there. A sealed property stays sealed.
  Listings give `sealedProps`, and `name`, `color` and `description` only
  where they aren't sealed. In Open mode they're opened as collections load,
  so CalDAV and CardDAV clients see them, and every write seals them again;
  they follow the collection's key (resealed when a folder key is proven or
  the service key rotates).
- **Published free/busy:** in Private mode the server can't read when
  someone is busy, so free/busy lookups (CalDAV's scheduling outbox, JMAP
  Principal/getAvailability) would find them always free. The app may
  publish busy periods instead, times and busy types only: `PUT
  /v1/dav/za/freebusy` `{start, end, busy: [{start, end, type?}]}` (RFC
  3339; BUSY, BUSY-TENTATIVE or BUSY-UNAVAILABLE; at most 400 days and
  10000 periods, overlaps merged), `GET` to see it, `DELETE` to withdraw
  it. Lookups answer from it (outside `start`..`end` nothing is busy); in
  Open mode what the server reads from the calendars counts too.
- **Sharing between zero-access accounts:** an owner's app looks up the
  other account's service key (`GET /v1/dav/za/keys/{address}`), seals the
  calendar's or address book's folder private key to it on the device
  (HPKE, info `pinal-za/v1 folder-share`, AAD `folder-share:<owner>:c<id>:
  <version>:<sharee>:<sharee fv>`) and sends `PUT
  /v1/dav/za/collections/{id}/shares/a<sharee>` `{rights: "read"|"write",
  keys: [{version, fv, sealed}]}`; `GET …/shares` lists them. The folder
  key must be a proven record of the collection's and `fv` the sharee's
  current key version; the sharee must be zero-access, and `dav.sharing`
  on. The sharee finds it under `shared` in `GET /v1/dav/za/collections`
  (`owner`, `myRights`, `keys`, `sealTo`) and uses the object routes with
  its id: reading, and with `write` storing objects sealed to the folder key
  (`PZD2`, a version shared with them). `DELETE …/shares/a<sharee>` (the
  owner, or the sharee leaving) stops it at once; since the sharee may keep
  the folder key, the owner's app should register a new folder key version
  afterwards. In Private mode the server never holds a folder key: it can't
  read what's shared any more than what isn't.
- **Shared collections in calendar apps** (`src/za_dav_shares.rs`, live
  setting `dav.zero_access_sharing`, off by default): while owner and sharee
  both use Open mode, the sharee's calendar and contacts apps find what's
  shared with them in the owner's home over CalDAV and CardDAV, and with
  `write` change it. Their app password opens their service key, that opens
  the folder key sealed to them, and the server holds it for that request
  only, whether the owner's apps are connected or not; nothing else of the
  owner's opens with it. It must match the owner's proven record. API and
  Pinal access tokens don't reach these. While the collection is sealed to a
  key version not shared with them yet, a sharee with `write` can only read.
  Either side leaving Open mode, or the share ending, counts at the next
  request. Attachments can't be added there.
- **Pinal's own apps** read and write ciphertext under `/v1/mail/za/*`
  (mailboxes, message pages, ranged blobs, app-sealed messages, key
  reseals, folder key records, sending) without the server ever holding a
  key. `POST /v1/mail/za/send` checks every recipient before anything is
  sent, as JMAP does: an entry that isn't an address or names an unknown or
  disabled local mailbox gets `400 invalid_recipients`, an outside address
  when the account may not send outside gets `403 forbidden_recipient`, and
  a temporary lookup failure gets `503`. `sendAt` must be an RFC 3339
  date-time no further ahead than `limits.max_hold_days` (`400
  invalid_send_at`). `GET /v1/mail/za/submissions/{id}` (its
  `submissionId`; `mail.send` or `mail.read`) answers `{submissionId,
  sendAt, undoStatus, deliveryStatus: {"<address>": {delivered,
  smtpReply}}}`, as this server saw it (`delivered`: `yes`, `no`, `queued`
  or `unknown`). Custom keywords set with `POST` or `PATCH
  /v1/mail/za/messages` (such as `$Pinned`) join the mailbox's keyword
  list, so IMAP clients see them in `FLAGS`; a message carries at most 100
  flags.
- **Folder keys** (ZERO-ACCESS.md §3): an app may register a key per
  mailbox (folder `m<mailbox id>`, `PUT /v1/mail/za/folders/{folder}/{version}`,
  create-only), its private half sealed to the service key. A record is
  sealed to only once it's *proven*: the app asks for a challenge (`POST
  …/folders/{folder}/{version}/challenge`, a nonce sealed to the current
  service key, good for ten minutes), opens it and sends `ZA-Proof:
  <expires>.<nonce>` with the `PUT` (sending the same record again with a
  proof proves one stored without; a wrong proof gets `403 bad_proof`). So a
  token alone can't make the server seal mail to a key of its choosing.
  Arriving mail (and an account's existing mail when it turns zero-access)
  is sealed to the destination mailbox's newest proven folder key made under
  the current service key version, else to the service key; after a
  rotation, mail goes to the new service key until the app registers folder
  keys under it. The row (`fv`, plus `folder` for a folder key) and the blob
  header (`PZM1`, or `PZM2` with the folder name) say which key opens a
  message; each mailbox's `sealTo` names the key its new mail gets, and
  `GET …/folders` lists beside the records which are proven and sealed to.
  A `PATCH` that moves a message answers `rekey: true` with `sealTo` when
  the app should reseal its content key (`POST …/messages/{id}/key` with
  `{fv, ek}` or `{fv, folder, ek}`; to a folder key only the copies in that
  mailbox change, to the service key every copy sealed to a service key).
  In Open mode the server opens folder keys with the service keys, first
  checking each record: its `sealed` key must open with a service key held
  there, match its `pub`, and its `mac` must be HMAC-SHA256 keyed by
  HKDF(that service key, `pinal-za/v1 folder-mac`) over the canonical JSON
  (za.js's) of the record without `mac`. A record that fails is refused for
  good (logged; listed with `refused: true`; never sealed to, and proving
  it again gets `409 refused`: the app registers a new version); one
  sealed to a service key that isn't held is left alone. It then reseals itself: on moves and copies
  (REST, IMAP, JMAP, IMAPSIEVE), when a folder key is proven, after a
  rotation and once when the keys are opened. A message an app stores
  sealed to another key than its mailbox's is resealed the same way. An
  account holds at most 4096 folder key records.
- **Folder keys for calendars and address books** work the same way, with
  folder `c<collection id>`, over `GET /v1/dav/za/folders`, `PUT
  /v1/dav/za/folders/{folder}/{version}` and `POST
  …/{folder}/{version}/challenge` (the collection must be the caller's, and
  the token needs its `calendar.write` or `contacts.write`; mail's routes
  refuse `c<id>` names, and each route lists only its own records). Objects
  the server writes (CalDAV and CardDAV in Open mode, scheduling, JMAP,
  and the move-over) are sealed to their collection's folder key as `PZD2`
  (`"PZD2"` | version u32 | folder length u8 | folder | object id (16) | ek
  length u16 | ek | `PZA1` file), else to the service key as `PZD1`; files,
  attachments and the scheduling inbox use the service key. An object
  bound into several collections (RFC 5842, or JMAP objects in more than
  one calendar) is sealed to their folder key only when they share one,
  else to the service key, which opens it in all of them. Its content key
  is then sealed to each collection's folder key as well and kept beside it
  (`src/za_bindings.rs`), so a sharee gets it as `PZD2` to the collection
  shared with them. Each collection
  in `GET /v1/dav/za/collections` has `sealTo`, each listed object its `fv`
  (and `folder`), and `PUT …/objects/{name}` accepts `PZD2` naming one of
  the account's records (`400 unknown_folder_key` otherwise) and answers
  `sealTo`. In Private mode the app reseals by storing the object again; in
  Open mode the server reseals after MOVE, BIND, REBIND and UNBIND, when an
  app stores an object sealed to another key, when a collection's folder
  key is proven, after a rotation and once when the keys are opened. The
  key each stored object is sealed to is kept beside it (`za_dav_keys`), so
  these passes find what to reseal in SQL.
- The Picacho app makes and uses folder keys (it registers one for each
  mailbox, calendar and address book this server seals to the service
  key). The formats are pinned both ways: the app opens what this server
  seals (its `tests/fixtures/za-folder-vectors.json`, printed by
  `za::za_tests::write_folder_vectors`), and this server opens what the app
  makes, its record's MAC included (`tests/fixtures/za-app-folder-vectors.json`,
  printed by the app's `sync::za::crypto::tests::write_app_folder_vectors`).
- **Real-time push** for Pinal's apps (`src/jmap/za_events.rs`), for mail
  and, when asked, calendars and contacts (below): JMAP,
  its EventSource, WebSocket and PushSubscription included, refuses
  zero-access accounts (passwords, API tokens, Pinal access tokens and
  console cookies alike), so their changes are announced under
  `/v1/mail/za/` instead, opaquely: a `ZaStateChange` names the mailboxes
  that changed (`{"m3": 88}`, id to mod-sequence), those removed, whether
  the mailbox list changed (a create, removal, rename, new role or
  UIDVALIDITY), and an opaque `state` (a keyed digest). Never names, roles,
  counts, sizes, senders or subjects. A stream with
  `types=mail,calendars,contacts` (any of them; `mail` alone by default)
  or a subscription with `types: [...]` also follows the account's
  calendars and task lists and its address books, and those shared with it
  (each type needs its read scope): `changed` maps each collection whose
  objects changed to its sync token (`{"c12": 4711}`, to page
  `…/objects?since=` from), `destroyed` names collections gone, and
  `collectionsChanged` says when one was made, removed, shared, renamed or
  recoloured. Followers of mail alone get exactly what they did before.
  - `GET /v1/mail/za/events` (Bearer, `mail.read` or `mail.metadata`) is a
    Server-Sent Events stream: `event: state` with the state as its `id`,
    first where things stand (every mailbox), then each change within about
    a second. `Last-Event-ID` (or `?since=`) resumes: nothing is sent until
    something changes after that state. `ping=` 5 to 300 seconds (30 by
    default, 0 for none, which still sends a comment line every minute);
    `closeafter=state` ends it after one change. A
    stream ends when its token stops being valid (checked every five
    minutes), the account stops being zero-access or its sessions are
    revoked; an account may hold 16 at once (`429 too_many_streams`).
    Browsers' `EventSource` can't send `Authorization`: `POST
    /v1/mail/za/events/ticket` (Bearer) answers `{ticket, expiresIn, url}`,
    and `GET /v1/mail/za/events?ticket=` opens the stream with it. A ticket
    works once, within 60 seconds (`401 invalid_ticket` after), so the token
    never goes in a URL; to reconnect, get a new ticket and pass `since=`.
  - `POST /v1/mail/za/push` `{deviceClientId, url, keys: {p256dh, auth},
    expires}` subscribes a Web Push endpoint, verified as JMAP's are (a
    `PushVerification` push, then `PATCH /v1/mail/za/push/{id}`
    `{verificationCode}`); `GET` lists them, `PATCH` also moves `expires`
    (at most 30 days), `DELETE` removes one, and an endpoint answering 404
    or 410 loses its subscription. `keys` are required: every push is
    encrypted (RFC 8291, with VAPID) and padded to 2048 octets, so the push
    service sees neither what changed nor how much; a change too large is
    sent as `truncated: true`. Push URLs must be https on public addresses,
    and requests go to the addresses that were checked. At most 20 per
    account; subscribing again with a `deviceClientId` replaces it. Each
    subscription keeps the mailboxes as it last heard of them, so a push
    tells only what changed since, across server restarts too.
  - An account is sent at most 10 verification pushes an hour, JMAP
    PushSubscription/set (`rateLimit`) and `/v1/mail/za/push` (`429
    rate_limited`) together.
- The REST routes (`/v1/mail/*`, `/v1/mail/za/*`, `/v1/dav/za/*`) answer
  CORS preflights for any origin with `GET, POST, PUT, PATCH, DELETE`, the
  request headers `Authorization`, `Content-Type`, `If-Match`,
  `If-None-Match`, `Range`, `Last-Event-ID` and `ZA-Proof`, and expose `ETag`,
  `Content-Range` and `Accept-Ranges`.
- `POST /api/v1/za/sessions/{account}/revoke` (admin) ends an account's
  live sessions and drops its keys at once. Pinal Accounts calls it when
  Mail leaves Open mode or an app password is deleted.
- Filters are unchanged for now.

## Known limits

- The protected-resource metadata names the whole server unless `auth.oidc.endpoint_resources` is on. Then `/dav/`, `/dav/files/`, `/.well-known/jmap` and `/jmap/session` name themselves; a client that wants the exact address (RFC 9728 §3.3, read strictly) has to start at one of these, not below them: a token for one calendar's address alone couldn't open its events, which have addresses of their own.
- IMAP RENAME moves a folder to another account (from `Shared/` to one's own folders, back, or between owners) only with `imap.move_between_accounts` on. Never the inbox, special-use folders, folders with OpenPGP-encrypted mail, or anything to or from a zero-access account.
- Zero-access accounts are told what this server saw of the mail they send (`GET /v1/mail/za/submissions/{id}`), not what bounces and read receipts say: those are in their mailbox, sealed, for the app to read. For other accounts, mail sent before reports were linked gets them only if its message is still here or it was sent with an ENVID.
- On a vCard 3.0 card, an address's street number, floor or district and a second surname are in lines of the server's own (`X-JSCONTACT-ADR`, `X-JSCONTACT-N`). Where an app saves the card without them, they're kept beside it for JMAP while the street or surnames stay the same. They're lost if the app changes that text, deletes the card and makes it again, or leaves two addresses that can't be told apart; if they're over 8 KiB; in an account export; and always for zero-access accounts, where nothing is kept beside the card.
- `CalendarEvent/queryChanges` with `expandRecurrences`, and `queryChanges` of events, tasks and cards in shared accounts, work from the results the server remembers: those of the last day, until it restarts, up to 16 queries for a sign-in in an account, 4 MiB of ids for a sign-in and 64 MiB for all. A state it no longer remembers is answered only if the results are still the same ids in the same order; otherwise it's `cannotCalculateChanges`: run the query again. An expanded query that finds more than 50,000 occurrences is refused (`cannotCalculateOccurrences`).
- In shared accounts, `Email/queryChanges` and `Mailbox/queryChanges` aren't answered (`canCalculateChanges` is false): run the query again. `/changes` there lists as `destroyed` whatever changed and can't be seen now, so it can name ids of things that were never shared, but nothing else about them.
- On calendars shared with them, people set their own name, time zone, default alerts and availability over JMAP only. CalDAV shows them their name, color, order and time zone, but the owner's default alarms and busy setting. With `dav.delegates_manage_calendars`, delegates rename the owner's calendars and set their time zone over CalDAV only: over JMAP both are the delegate's own. The color, keywords, alerts and free/busy status of an event in a shared calendar are the same for everyone, where JMAP Calendars (§5.4) keeps them for each person.
- A changed occurrence with `RANGE=THISANDFUTURE` counts as that occurrence alone in time ranges, free/busy and expansion; later ones stay where the series has them.
- Zero-access calendars can't be delegated: each needs its key sealed to the other person by the owner's app. Sharing them one by one works.
- DAV invitations: what's shared stays at its owner's address, and people can't be invited from other servers. JMAP has no standard for invitations, so apps that use JMAP alone show them only if they know this server's own capability for them (`docs/JMAP-INVITATIONS.md`).
- PACC names the identity provider only with `auth.oidc.open_clients`, because the provider has to meet the OAuth profile for open public clients too, which this server can't vouch for. WebDAV files are left out then: the profile has no scope for them. ManageSieve is never named (it has no port with TLS from the start), nor are servers on unusual ports (the draft has no way to name them).
- WebSocket clients that ask for a 256-byte deflate window (`server_max_window_bits=8`) go uncompressed.
- JMAP `logs` name an error inside the server by a reference only; its text is in the server's log beside the same reference.
- FileNode: PATCH at the write URL takes unified diffs (`text/x-diff`, named in `Accept-Patch`) on files up to 64 MiB; other formats answer 415, and apps that look for formats only in the draft `blob2` capability find none. Folders are shared (`dav.file_sharing`) to read or to read and write, and never from zero-access accounts, whose files WebDAV doesn't copy or move to anyone else's either. Groups folders are shared with (`dav.file_sharing_groups`) are those set on accounts here. LDAP's count too with `dav.file_sharing_ldap_groups`, as the directory said within the last 5 minutes, but not where LDAP binds as the user. Single sign-on's count with `dav.file_sharing_sso_hours`, for that many hours after the provider last named them: it can't be asked, so someone who left there keeps access until then or until they sign in again. Searching in files reads text files up to 1 MiB, and is refused past 5000 files or 64 MiB.
- CONVERT doesn't convert HEIC pictures, or iWork documents saved without a PDF preview. Pictures over 64 megapixels are refused.
- CONVERT draws SVG text in the server's own fonts (as wide as Arial, Times New Roman and Courier New), which have Latin, Greek, Cyrillic, Hebrew, Arabic, Armenian, Georgian and common symbols. Drawings with other characters (Chinese, Hindi, Thai, emoji), fonts of their own or HTML text are refused, as are those that need other files.
- HDR pictures (AVIF in PQ or HLG) come out in ordinary sRGB, bright parts pressed together. Those in ICtCp or constant-luminance colors are refused.
- An animation stays one only when a GIF or WebP is converted to GIF or APNG (`image/apng`), not to WebP. As JPEG or PNG it's the first picture, and so is an animated PNG as anything.
- Zero-access calendars and address books shared with another zero-access
  account show over CalDAV and CardDAV only with `dav.zero_access_sharing`
  (off by default) and while both people use Open mode; otherwise over
  `/v1/dav/za` only. Sharees can't open objects the server sealed after the
  owner's service key rotated (until a new folder key is registered and
  shared), nor one in several collections that an app stored through
  another of them (until the owner's next Open-mode session). `GET /v1/dav/za/keys/{address}` tells a zero-access account which
  local addresses are zero-access, and the key it returns comes from this
  server (apps should show its fingerprint to compare). Object sizes and
  collection sync tokens stay readable.
- Sieve `snooze`: mail filtered as junk goes to Junk when the script names no folder.
- Sieve scripts: one that runs for more than 5 seconds (waiting and `convert` aside), changes a body more than 512 times or makes more than 1 GiB of changed messages fails, as does any script on a message with more than 100,000 header fields. The message is then kept as it came, even if the script would have discarded it: a sender can bring that about with a message made for it (tens of megabytes, or thousands of parts). After 16 converted parts or 10 seconds of converting `convert` fails; variables are cut at 64 KiB. `foreverypart` visits only the parts of a multipart message, not the message itself, unless the live setting `sieve.foreverypart_message` is on. In IMAPSIEVE, body changes go with copies, redirects and snoozed copies; the message kept in its folder stays as it came, as RFC 6785 §3.1 requires.
- `security.no_soliciting` over a relay link: over SMTP, when only the `Solicitation:` field names the class (not `SOLICIT=`) and the message's other recipients take it, the upstream accepts it, and the sender is told by a bounce. The same goes for mail that arrives before the upstream has heard of a class (up to a minute), and where one of the servers is from before this.
- DMARC failure reports (`reports.send_dmarc_failures`) leave out the content and hide all addresses. Mail that passed by SPF or DKIM alone is reported (`fo=1`, `d` or `s`) only with `reports.send_partial_dmarc_failures`; of `fo=1:d` or `fo=1:s` only the letters are read. Mail for a relay peer is reported only if the peer has the same settings on and says within a day that all its recipients are mailboxes there and none is zero-access. Mail received through Cloudflare, or that goes on to other servers, isn't reported.
- An aggregate DMARC report tells apart 5,000 kinds of mail a day for a domain (50,000 for all); past that, only mail like what was already seen is counted.
- S/MIME checks trust the system certificate bundle plus `[smime] trust_anchors`. Revocation is checked only with `security.smime_revocation`, by CRLs of up to 10 MiB on public addresses (no delta or indirect CRLs), and where a certificate names none of those, or none can be had, by OCSP, only with `security.smime_ocsp`.
- Public file links (`dav.public_links`) are read-only. Their URLs can be shown again only with `dav.public_links_kept` and storage encryption, for links made since both are on: otherwise only the token's hash is kept. A folder's zip holds at most 10,000 files and folders and 4 GB.

## Security

- TLS 1.2+ (rustls on AWS-LC) with **post-quantum key exchange** first: X25519MLKEM768 (ML-KEM, FIPS 203, hybrid with X25519), then ML-KEM-1024, with P-384, X25519 and P-256 for clients without it; certificates the server makes (ACME, self-signed) are ECDSA P-384, and an older ACME key moves to P-384 without breaking DANE (the next key's TLSA record is suggested first). `[crypto] cnsa` limits the server to CNSA 2.0/1.0 algorithms. Which algorithm is used where: [docs/CRYPTO.md](docs/CRYPTO.md). STARTTLS discards pipelined plaintext (no command injection); plaintext passwords refused without TLS (configurable for localhost).
- Argon2id password hashing (19 MiB, 2 passes); constant-time handling of unknown users.
- Brute-force protection shared by IMAP, SMTP and the console: failures per IP → temporary ban; manual bans and allowlist in the console.
- No open relay: unauthenticated mail is accepted only for local domains; authenticated users may only send as their own addresses or active aliases (including aliases that reach them through other aliases, up to six hops, as delivery follows them), mailboxes they were granted Send As for, or a +tag of any of these (`alias+tag@domain`). With `security.enforce_sender_ownership` (the default), this holds for the message's From and Sender fields as well as the envelope, over SMTP submission (`550 5.7.1 SendAsDenied`/`SendOnBehalfDenied`), JMAP EmailSubmission (`forbiddenFrom`) and the zero-access send: every From address must be the account's own or a Send As mailbox, or a Send on Behalf mailbox with Sender naming the account's own address; any Sender must be the account's own or a Send As mailbox. A resent message (Resent-From, RFC 5322 §3.6.6) is checked by its newest Resent-From and Resent-Sender instead, so redirecting mail keeps its original From; its original From and Sender must then be addresses the account could name itself, or the account must hold a message with the same Message-ID from those addresses (a redirect of mail it got; zero-access mail matches by its Message-ID alone), so a Resent-From can't front a forged From. Administrators aren't checked. A JMAP EmailSubmission's `mailFrom` must be its identity's address or a +tag of it, or the account's own address when the identity is sent on behalf of a mailbox (otherwise `forbiddenMailFrom`).
- Inbound SPF/DKIM/DMARC with `Authentication-Results` (a sender's own in this server's name are removed, RFC 8601 §5), DMARC `p=reject` honored, quarantine to Junk; DNSBL and rDNS checks.
- **BIMI** (`src/bimi.rs`): inbound mail that passed DMARC under `p=quarantine` or `p=reject` (not `t=y`) gets a `bimi=` result in `Authentication-Results`: `pass` (with `policy.authority=pass` when the record's mark certificate checked out, `none` for a self-asserted record without `a=`), `none` (no record), `fail` (a bad record, several records, or a certificate that didn't check out, `policy.authority=fail`), `declined`, `skipped` (DMARC not passed or not enforcing; no lookup is made) or `temperror`, with `header.d`, `header.selector` and `policy.authority-uri`. The record is looked up at `default._bimi.<author domain>`, then at the organizational domain; a `BIMI-Selector` header picks another selector only when an aligned, passing DKIM signature covers it. Mark certificates (VMC/CMC) are fetched over HTTPS from public addresses only (256 KiB, 10 s, at most 3 HTTPS redirects), must chain to a Mark Verifying Authority root in `assets/bimi/roots.pem`, be current, carry the BIMI extended key usage, name the domain and carry an SVG logo and a proof from a Certificate Transparency log the BIMI Group accepts (`assets/bimi/ct-logs.pem`, checked in `src/ct.rs` without asking the log); results are cached (1 h valid, 10 min invalid, 2 min unreachable), and messages arriving together share one fetch. The chain is checked for revocation by the CRLs its certificates name (`src/revocation.rs`): a revoked certificate is a `fail`, a list that can't be fetched a `temperror`. That needs outgoing HTTP on port 80. The `l=` logo is never fetched. The `bimi=` entry is also in the `ARC-Authentication-Results` of forwarded mail the server seals. Mail received through Cloudflare Email Routing gets its own `Authentication-Results: <hostname>; bimi=…`: looked up only on Cloudflare's `dmarc=pass`, with DKIM and DMARC evaluated again here (on Cloudflare's SPF result) for the policy and the selector, and both must pass. Senders' `BIMI-Location` and `BIMI-Indicator` headers are removed from inbound mail, Cloudflare's included. In the console, a domain's *BIMI logo* and *mark certificate* addresses produce the optional `default._bimi.<domain>` TXT record to publish, and the live DNS check (`GET /api/v1/domains/{id}/dns`, `bimi`) reports what is published, whether DMARC enforces, the certificate check and what to fix.
- API tokens are 256-bit random values stored as SHA-256 hashes, shown once, scoped (`admin`, `jmap`, `mail`) and optionally expiring. Bearer requests never fall back to cookies; JMAP POSTs never accept cookies.
- Console: random 256-bit session tokens stored hashed; `HttpOnly; SameSite=Strict; Secure` cookies; mandatory `X-Picacho` header on writes (CSRF); strict CSP, `frame-ancestors 'none'`, no-referrer; secrets in settings are never sent back to the browser.
- TLS client certificates (`[tls] client_ca`) are verified by rustls against those CAs only, and checked against their CRLs (`client_crl`); on HTTPS they're never used for requests from other sites (CSRF, cross-site WebSockets), and zero-access accounts don't open with them.
- Bounded line, literal, message, message header (1 MB, over SMTP and from Cloudflare), recipient, connection-per-IP and MIME nesting limits; timeouts on every phase.
- Blob names are HMACs when encryption is on, so stored object names reveal nothing about content.

## Performance

- Tokio throughout; IMAP ENVELOPE/BODYSTRUCTURE are computed once at delivery and stored, so FETCH of structure never touches message bodies.
- JMAP listings that ask for header fields read only the message's header, not its body (encrypted messages are still decrypted whole).
- Content-addressed storage deduplicates identical messages and attachments; an in-memory cache serves repeated reads.
- Flag updates are atomic per mailbox (no lost updates between concurrent sessions); IMAP sessions are woken by in-process notifications and verify against a per-mailbox modification sequence.
- Verified credentials are cached briefly (keyed by HMAC) so clients that reconnect often don't pay for Argon2 every time.

## Testing

```bash
cargo test                 # unit tests + an end-to-end SMTP→IMAP test (no Docker)
scripts/imaptest.sh        # Dovecot imaptest compliance suite (needs Docker)
STRESS=30 scripts/imaptest.sh select   # plus a 30 s, 10-client stress run
scripts/imaptest.sh fetch-body         # a single imaptest script
```

`scripts/imaptest.sh` builds the server, starts a throwaway instance (`tests/imaptest.toml`), completes onboarding through the API, creates test users and runs the official `dovecot/imaptest` image against it. Current result, with imaptest built from source (18439bd): **74 test groups, 6 failed, none skipped; base protocol 0/460 failed; extensions 35/364 failed**, and a clean 30 s stress run. What fails:

- `urlauth`, `urlauth2`, `urlauth-binary` (25): they write `imap://user@domain/` for an account that signs in as `user@domain`. Written `user%40domain@host`, with two messages for `urlauth2` to fetch, 1 of 35 fails: `urlauth-binary` expects 0 lines in a text of 3.
- `uidbatches` (8): it wants ranges lowest first and the same answer twice, where RFC 10022 has them highest first and lets a server refuse; batches of 1 are refused too.
- `search-partial`, `sort-partial` (1 each): `PARTIAL 4:2` is answered as asked, not as `2:4`.

The parsers that strangers feed (WebSocket frames and handshakes, pictures and documents for CONVERT, MIME, Sieve scripts and the messages they make, keywords, solicitation classes, WebFinger, DMARC reports) are fuzzed with changed and generated input: `cargo test` runs a few hundred fixed cases of each. To run them for longer, one target at a time, with optimisation and all checks on:

```bash
CARGO_PROFILE_DEV_OPT_LEVEL=3 PICACHO_FUZZ_SECONDS=1200 PICACHO_FUZZ_THREADS=4 \
  cargo test --lib -- --exact mime::fuzz_tests::fuzzed --nocapture   # all: cargo test --lib -- --list | grep fuzz
```

`PICACHO_FUZZ_SEED` picks where it starts. A case that fails, hangs, or takes time or memory out of proportion is printed as `PICACHO_FUZZ_CASE=…`, which runs that one alone (`src/fuzz.rs`).

`scripts/davtest.sh` runs the WebDAV **litmus** suite and Apple's **CalDAVTester** (CalDAV and CardDAV core suites) in Docker against a throwaway server. Current result, with the tools built from source: litmus **104/104** (0.13: basic, copymove, props, locks, http) and 106/106 (0.18). CalDAVTester core suites: **479 passed, 74 failed, 148 skipped**, counting the calendar-query and expansion tests (`reports.xml`: 61 passed, 7 failed, 47 skipped), which didn't run before: they first store a VFREEBUSY, which the script now leaves out. Skipped tests need features `tests/docker/caldavtester/serverinfo.xml` doesn't turn on (scheduling, sharing, proxies, attachments). Most failures expect Apple CalendarServer behaviour: the `/.well-known` target being the server root, scheduling inbox and outbox, a non-ASCII test principal, and server-side repair of malformed data. Two need `RANGE=THISANDFUTURE` (see Known limits).

`tests/app_requests.rs` sends requests in the form the Picacho app writes them: messages from parts, header searches, folder sharing, working in someone else's mailbox, snoozing (JMAP, IMAP SNOOZE and Sieve), contact photos and labels, Sieve filters as the app writes them (address book, notifications, invitations, refusals) and turns on as it saves them, the types a push names, the session state, folder names in Sieve and IMAP URLs, `REPLACE` of large drafts, searches in shared folders, forged `Authentication-Results`, DKIM for local recipients, both DKIM keys, DNS suggestions, the PACC record check, and DMARC aggregate and failure reports against a local DNS server.

`tests/app_parity.rs` covers Sieve ihave, editheader, duplicate, annotations and body changes, OBJECTID+, SETQUOTA, Memos, JMAP owners, REST calls and logs, PACC, calendars shared by invitation (answers, asking before sharing, and over JMAP) and put in order, foreverypart over whole messages, and IMAPSIEVE snoozing. It runs against PostgreSQL too, with `PICACHO_TEST_POSTGRES`.

`tests/api_jmap.rs` also opens every console page at its own address, as a reload does, and checks that a request body the API refuses says which field is wrong.

`tests/file_sharing.rs` checks what people a folder is shared with reach over WebDAV and JMAP, and what they don't, sharing with groups, and copies and moves between two people's files; how long single sign-on's groups count; `tests/ldap.rs` who the directory says is in a group; `src/jmap/without_mail_tests.rs` goes through every JMAP method with every scope, and `tests/app_scopes.rs` the routes, push and sign-in for open public clients; `tests/imap_move_folder.rs` folders moved between accounts, whose rights count and what's refused; `tests/za_sharing.rs` signs zero-access accounts in with app passwords against a stand-in for Pinal Accounts and shares calendars between them; `tests/dav_links.rs` also covers link passwords and folder links. SVG and AVIF conversion is tested with damaged pictures and drawings made to run forever, which only end their own process (`tests/mail_extras.rs`). A unit test reads the IMAP source and fails on a reply without a translation.

`cargo test` also runs end-to-end tests for the REST API (tokens, CSRF rules), JMAP (compose a draft, submit it, move it to Sent, read it as the recipient), single sign-on against a mock identity provider (linking, provisioning, admin groups, open-redirect protection, password lockout, first-run setup via SSO), the extensions the Picacho app uses (IMAP OBJECTID/SAVEDATE/PREVIEW/SEARCHRES/REPLACE, SMTP FUTURERELEASE, JMAP held submissions with undo, identities, blobs, Email/parse and read receipts, POP3, CalDAV free/busy, and encryption at rest checked by decrypting as the app does; IMAP4rev2, UTF-8 names, UIDONLY, PARTIAL, NOTIFY during IDLE, URLAUTH with BURL, Email/queryChanges, Mailbox subscriptions with sortAsTree/filterAsTree and Mailbox/queryChanges, EmailSubmission/queryChanges, JMAP full-body search and SearchSnippet/get, JMAP over WebSocket (HTTP/1.1 and HTTP/2, compressed or not, deflate bombs and bad frames), and JMAP Calendars/Contacts checked against CalDAV/CardDAV), Kerberos against a throwaway MIT realm (`cargo test --test kerberos -- --ignored`), LDAP against an in-process directory (search and direct bind, filter injection, empty-password binds, groups, local fallback, unreachable directory, SSO accounts using directory passwords in mail apps) and provider access tokens (JWKS verification, refused issuers/audiences/algorithms/forgeries, scope mapping for IMAP, SMTP, JMAP, DAV and the account API, provisioning, and the REST API). `tests/server_extras.rs` covers the newer protocol extensions: IMAP limits, LANGUAGE, UNAUTHENTICATE, FILTERS, ANNOTATE, URLAUTH=BINARY, referrals and IMAPSIEVE; SCRAM; SMTP RRVS, SUBMITTER, MTRK/MTQP, ETRN, ODMR and NO-SOLICITING; keywords set at delivery; JMAP Web Push, Tasks, notifications, masked email and S/MIME; DAV sharing, Schedule-Tag, Prefer, add-member, REBIND, jCal/jCard, the time-zone service, RSCALE and working hours; and the zero-access ciphertext API, its folder keys for mailboxes, calendars and address books (proofs, sealing, record checks in Open mode, reseals after moves, binds and rotations, the move-over), its event stream and its Web Push (mail, and calendars and contacts by collection), sealed collection names and colours, hidden object kinds, published free/busy, and calendars shared between zero-access accounts. Its conformance tests for the protocol gaps closed for the Picacho app cover BIND/UNBIND/REBIND with DAV:resource-id across listings, REPORTs and sync-collection; Preference-Applied on add-member POSTs; JMAP `shareWith` pointer patches, sharing on create and sharees; VJOURNALs kept out of JMAP by id and in queries; task waiting, due dates without a start, `recurrenceRule(s)` and acknowledged alerts; mTLS on HTTPS for CalDAV, CardDAV and JMAP; and zero-access send's recipient, sender, hold and rate checks. `tests/client_extensions.rs` adds free-busy-query with prioritised VAVAILABILITY, full-body Email/query over encoded and HTML bodies, and mailbox subscription edges with paged trees. `tests/dav_bind.rs` covers WebDAV bindings (BIND/UNBIND/REBIND, resource-id, parent-set, locks and scheduling across bindings, calendar deletion, export/import, and binds racing deletes and writes; with `PICACHO_TEST_POSTGRES` it checks PostgreSQL's row locking). `tests/dav_links.rs` covers public file links the way the Picacho app uses a Nextcloud server for large attachments (`/remote.php/dav/`, the OCS share API in v1/v2 and XML/JSON, downloads with ranges and validators, refusals, ownership and token scopes, MOVE/overwrite/delete, expiry, revocation and the setting). `tests/mail_extras.rs` covers IMAP CONTEXT, UIDBATCHES, THREAD=REFS and CONVERT as the Picacho app uses them; `tests/auth_extras.rs` SCRAM channel bindings on four protocols, password preparation, POP3 `UTF8 USER` and DELIVERBY; `tests/jmap_extras.rs` folder changes in shared mailboxes, delivery reports and read receipts (forged ones too) and header listings; `tests/dav_extras.rs` RDATE and EXRULE, participant identities, alias addresses and delegates, also changing calendar settings; `tests/files_extras.rs` files over JMAP and WebDAV, and contacts edited over JMAP and CardDAV in turn. Set `PICACHO_TEST_POSTGRES=postgres://user@host:port` to run those five, `tests/server_extras.rs` and `tests/client_extensions.rs` on PostgreSQL instead of SQLite (a fresh database per test, made through that server's `postgres` database).

## Layout

| Path | What |
| --- | --- |
| `src/config.rs` | `config.toml` (all optional) |
| `src/settings.rs` | live settings (database or file) |
| `src/db.rs` | metadata store, SQLite/PostgreSQL |
| `src/blob.rs` | local / S3 / database blobs, attachment splitting, encryption |
| `src/mime.rs` | MIME parser, ENVELOPE, BODYSTRUCTURE, RFC 2047 |
| `src/fuzz.rs` | fuzzing for the unit tests: random input, time and memory limits |
| `src/imap/` | IMAP server (parser, FETCH, SEARCH, sequence sets) |
| `src/smtp/` | SMTP server, recipient resolution, SRS, DKIM; `expansion.rs`: DSN parameters of aliases and forwarding |
| `src/queue.rs` | outbound queue: direct MX, relays, webhooks, bounces |
| `src/jmap/` | JMAP session, API dispatcher, uploads/downloads, push, mail methods |
| `src/imap/sort.rs` | SORT and THREAD (RFC 5256) |
| `src/oidc.rs` | OpenID Connect sign-in (relying party) |
| `src/ldap.rs` | LDAP directory passwords (search/bind, groups, account mapping) |
| `src/directory.rs` | Contact directory: group and claim sync, visibility rules, vCards (`src/dav/directory.rs` serves it) |
| `src/submit.rs` | sending for accounts: now, or held until later (FUTURERELEASE/HOLDUNTIL), with delivery status; who may be named in the envelope, From and Sender |
| `src/delegation.rs` | Send As and Send on Behalf grants |
| `src/encryption.rs` | encryption at rest to the owner's OpenPGP key (PGP/MIME) |
| `src/pop3.rs` | POP3 server |
| `src/gssapi.rs` | Kerberos (SASL GSSAPI) acceptor over the system's GSS-API |
| `src/imap/notify.rs`, `src/imap/urlauth.rs`, `src/imap/utf7.rs` | IMAP NOTIFY, URLAUTH (and URLAUTH=BINARY), modified UTF-7 |
| `src/imap/annotate.rs`, `src/imap/imapsieve.rs`, `src/imap/lang.rs` | IMAP ANNOTATE, IMAPSIEVE, LANGUAGE translations |
| `src/scram.rs`, `src/precis.rs` | SASL SCRAM for IMAP, SMTP, POP3 and ManageSieve; password preparation (RFC 8265, RFC 4013) |
| `src/imap/context.rs`, `src/imap/batches.rs` | IMAP CONTEXT, UIDBATCHES |
| `src/imap/convert.rs`, `src/imap/transcode.rs`, `src/imap/picture.rs` | IMAP CONVERT and its conversions |
| `src/imap/apart.rs`, `src/imap/svg.rs`, `src/imap/avif.rs` | SVG and AVIF for CONVERT, read in a separate process with limits on time, memory and files |
| `src/imap/heif.rs`, `src/imap/tone.rs` | The AV1 pictures an AVIF file is made of, tiles included, and HDR colors as sRGB |
| `src/imap/apng.rs` | Animated PNG for CONVERT |
| `assets/fonts/` | The fonts SVG text is drawn in, unmodified, with their licenses: Liberation 2.1.5 and DejaVu Sans 2.37 |
| `src/mtrk.rs`, `src/odmr.rs` | SMTP message tracking (MTRK, MTQP server); On-Demand Mail Relay (ATRN) |
| `src/smime.rs` | S/MIME signature checks for JMAP |
| `src/revocation.rs` | Certificate revocation by CRL, for S/MIME signers and BIMI mark certificates |
| `src/ocsp.rs` | Certificate status by OCSP, for S/MIME signers' certificates without a CRL to be had |
| `src/ct.rs` | Certificate Transparency proofs of BIMI mark certificates (logs in `assets/bimi/ct-logs.pem`) |
| `src/jmap/push.rs`, `src/jmap/tasks.rs`, `src/jmap/notify.rs`, `src/jmap/masked.rs` | JMAP Web Push, Tasks, notifications, masked email |
| `src/jmap/za_rest.rs` | ciphertext API for Pinal's apps (`/v1/mail/za`) |
| `src/dav/share.rs`, `src/dav/jcal.rs`, `src/dav/tzdist.rs`, `src/dav/rscale.rs` | DAV sharing (ACL); jCal/xCal/jCard/xCard; time-zone service; calendar systems of recurrence rules (RSCALE) |
| `src/dav/jscal.rs`, `src/jmap/dav.rs` | JSCalendar/JSContact conversion; JMAP Calendars, Contacts and Principals |
| `src/dav/jscal/card_fields.rs` | contacts' further fields, `vCardProps` and JSPROP |
| `src/dav/jscal/comps.rs` | order and separators of name and address components (JSCOMPS) |
| `src/dav/jscal/parts.rs` | name and address parts vCard 3.0 has no fields for, beside N and ADR |
| `src/dav/card_parts.rs` | those parts kept beside a card an app saved without them |
| `src/dav/jscal/occurrences.rs`, `src/jmap/dav/occurrences.rs` | single occurrences of a repeating event; `expandRecurrences` and their ids in JMAP |
| `src/jmap/dav/remembered_queries.rs` | `CalendarEvent/queryChanges` with `expandRecurrences`, and `queryChanges` of events, tasks and cards in shared accounts: the results it remembers |
| `src/dav/recurrence.rs`, `src/dav/rrule.rs`, `src/dav/proxy.rs` | recurrence expansion; recurrence rules; calendar delegates |
| `src/time.rs` | dates and time zones (jiff), with the IANA database built in |
| `src/dav/participant.rs`, `src/jmap/participants.rs` | who a person is in events |
| `src/jmap/preferences.rs` | CalendarPreferences |
| `src/jmap/invitations.rs`, `docs/JMAP-INVITATIONS.md` | sharing invitations and their answers over JMAP |
| `src/jmap/filenode.rs`, `src/jmap/filenode_plan.rs` | JMAP FileNode; the order its changes are made in |
| `src/jmap/filenode_share.rs`, `src/jmap/filenode_write.rs`, `src/dav/replace.rs` | FileNode rights and `shareWith`; direct HTTP writes; replacing a file only while it's the one known |
| `src/jmap/unified_diff.rs` | applying a unified diff, for PATCH |
| `src/dav/file_share.rs`, `src/dav/file_groups.rs`, `src/dav/outside_groups.rs`, `src/dav/symlink.rs` | folders shared with people here; and with groups; who LDAP and single sign-on say is in them; symbolic links |
| `src/dav/copy_across.rs`, `src/dav/destination.rs` | WebDAV COPY and MOVE between two people's files; whether a Destination is on another server |
| `src/dav/links.rs`, `src/dav/link_password.rs`, `src/dav/link_folder.rs`, `src/dav/link_kept.rs`, `src/dav/ocs.rs` | public file links; their passwords; links to folders; showing their URLs again; the Nextcloud share API |
| `src/jmap/shared_mailbox.rs`, `src/submission_reports.rs` | Mailbox/set in shared accounts; bounces and read receipts linked to sent mail |
| `src/jmap/ws.rs`, `src/websocket.rs` | JMAP over WebSocket; WebSocket handshake, frames and compression |
| `src/jmap/compose.rs`, `src/jmap/mail_sharing.rs`, `src/snooze.rs` | messages Email/set makes from parts; Mailbox `shareWith`; snoozed mail |
| `src/dav/push.rs` | WebDAV Push |
| `src/dav/invites.rs`, `src/dav/order.rs` | DAV sharing by invitation; ordered collections |
| `src/dav/manage.rs` | delegates who make, delete, share and rename the owner's calendars |
| `src/dav/personal.rs` | a person's own name, color, time zone, alerts and busy setting for calendars shared with them |
| `src/imap/objectid.rs`, `src/imap/quota.rs` | IMAP OBJECTID+, SETQUOTA |
| `src/imap/folders.rs`, `src/imap/lang_catalog.rs` | IMAP CREATE, RENAME and DELETE under `Shared/`; reply texts in German, French and Spanish |
| `src/imap/folder_move.rs` | IMAP RENAME between accounts |
| `src/jmap/call.rs` | JMAP REST calls and `logs` |
| `src/jmap/without_mail.rs` | JMAP for tokens without mail: what each method needs, and states that don't tell of mail |
| `src/sieve/edit.rs`, `src/sieve/stored.rs` | Sieve editheader; annotations and duplicates |
| `src/sieve/interp/body.rs`, `src/sieve/compose.rs` | Sieve extracttext, replace, enclose and convert; the messages they make |
| `src/keywords.rs`, `src/solicit.rs` | Keywords set at delivery (RFC 9979); solicitation classes (RFC 3865) |
| `src/web/pacc.rs` | PACC, a domain's configuration for apps, and the check of its DNS records |
| `src/web/webfinger.rs` | WebFinger, a domain's identity provider |
| `src/web/dns_suggestions.rs` | CAA and OPENPGPKEY records suggested for a domain |
| `src/resource.rs`, `src/dpop.rs` | OAuth resource server: verifies the identity provider's access tokens, and DPoP proofs and nonces |
| `src/resource/endpoints.rs` | endpoints as OAuth resources of their own |
| `src/resource/open_clients.rs` | the OAuth profile for open public clients: its scopes, OAUTHBEARER failures, what the provider lacks |
| `src/jmap/rest.rs` | Pinal Mail REST API (`/v1/mail`) on the JMAP engine |
| `src/outbound/` | direct MX client: MTA-STS, DANE, TLS-RPT counters, DSN, CHUNKING, REQUIRETLS; `smtp_relay.rs`: DSN, DELIVERBY and `SOLICIT=` to SMTP relays |
| `src/filter/` | content filter, Bayes, rspamd and ClamAV clients, greylisting |
| `src/sieve/`, `src/dav/imip.rs` | Sieve parser and interpreter, delivery, vacation and notifications, ManageSieve; invitations by mail |
| `src/dav/` | WebDAV/CalDAV/CardDAV server, iCalendar/vCard engine, locks, reports |
| `src/relay.rs` | Picacho-to-Picacho relay link (both sides) |
| `src/held.rs` | mail held for relay peers and ODMR: DSN and DELIVERBY while it waits |
| `src/za.rs` | zero-access mail: sealing, keys, Open-mode sessions |
| `src/za_dav_shares.rs`, `src/za_bindings.rs` | shared zero-access collections over CalDAV and CardDAV; objects in several of them |
| `src/reports.rs`, `src/reports/dmarc.rs` | TLS reports, and reading both kinds; DMARC aggregate reports sent |
| `src/reports/failures.rs`, `src/reports/questions.rs` | DMARC failure reports (RFC 9991), redacted and rate-limited; asking relay peers whether their mail may be reported |
| `src/bimi.rs` | BIMI: inbound `bimi=` results, mark certificate checks, Domain Health record check |
| `src/acme.rs`, `src/tls.rs` | ACME certificates, hot-reloadable TLS |
| `src/ops.rs` | audit log, retention, orphan sweep, export/import, IMAP migration, backup |
| `src/metrics.rs` | Prometheus counters and gauges |
| `src/web/` | console API and embedded Svelte app |
| `web/` | Svelte 5 console |

## Deploying

A [Dockerfile](Dockerfile) builds the console and server into one image (`docker build .`). Mount a volume at `/var/lib/picacho`, put `config.toml` at `/etc/picacho/config.toml` (optional), and publish 25, 465, 587, 143, 993, 4190 and 8080 (and 80 for ACME; 1038 for message tracking, 366 if ODMR is on). Run `docker logs` once to read the access key.

[docker-compose.yml](docker-compose.yml) does all of this: set `hostname`, run `docker compose up -d`, and read the key with `docker compose logs picacho`. It has a commented-out PostgreSQL service for those who'd rather not use SQLite.
