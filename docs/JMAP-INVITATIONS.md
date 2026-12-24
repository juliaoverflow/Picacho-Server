# JMAP share invitations

People here share calendars and address books by invitation over WebDAV (draft-pot-webdav-resource-sharing-04), and with the live setting `dav.ask_before_sharing` over JMAP too. JMAP has no standard type for an invitation or an answer to one, so this server has a capability of its own for them (RFC 8620 §1.8):

    https://pinal.tech/jmap/share-invitations

It's in the session while sharing is on and the app may use calendars or contacts. The account's entry has `maxCommentLength`, the most characters a comment may have. Methods work only in the sign-in's own account and in requests that name the capability in `using`.

An app sees invitations and answers about calendars and task lists if it reaches calendars, and about address books if it reaches contacts. To answer or remove one it needs write access to the same. Invitations from zero-access accounts aren't shown.

## ShareInvitation

An invitation that waits for this person's answer. Nothing is shared with them yet.

| Property | Type | |
|---|---|---|
| `id` | Id | asked again after a no, the same person has the same id for the same collection |
| `created` | UTCDate | when they were last asked |
| `owner` | Entity (RFC 9670 §3) | whose it is: `name`, `email`, `principalId` |
| `objectType` | String or null | `Calendar`, `TaskList` or `AddressBook`. `Calendar` where it takes tasks as well; null where JMAP has no type for it (a calendar of notes only) |
| `objectAccountId` | Id | the account it will be in |
| `objectId` | Id or null | its id there. Neither can be used before the invitation is accepted |
| `name` | String | |
| `rights` | String[Boolean] or null | what `myRights` will say; null without an `objectType` |
| `comment` | String or null | from whoever shared it |

All are set by the server.

- **ShareInvitation/get**, **/changes**, **/query**: standard. `/query` takes no filter, sorts by `created` (newest first by default), and has no `/queryChanges`.
- **ShareInvitation/set**: only `destroy`. It removes the invitation without an answer, and the owner isn't told. To answer, use `respond`.
- **ShareInvitation/respond**: accepts or declines.

### ShareInvitation/respond

Arguments:

- `accountId`: Id
- `responses`: Id[Response], at most `maxObjectsInSet`. A Response has `accept` (Boolean) and optionally `comment` (String or null), which the owner sees.

Response:

- `accountId`, `oldState`, `newState`
- `responded`: Id[Object or null]. For a yes, `objectAccountId` and `objectId`: the account is now in the session. For a no, null.
- `notResponded`: Id[SetError]. `notFound` (answered, taken back or gone), `forbidden` (this app may only read it) or `invalidProperties`.

An answered invitation is destroyed. A yes also makes a `ShareNotification`, as any change of rights does.

```json
[["ShareInvitation/respond", {
  "accountId": "a2",
  "responses": {"I7": {"accept": true, "comment": "Thanks"}}
}, "0"]]
```

```json
[["ShareInvitation/respond", {
  "accountId": "a2", "oldState": "41", "newState": "44",
  "responded": {"I7": {"objectAccountId": "a3", "objectId": "c12"}},
  "notResponded": {}
}, "0"]]
```

## ShareInvitationAnswer

What someone answered, for the collection's owner. The last answer of each person to each collection is kept, for 30 days or until removed.

| Property | Type | |
|---|---|---|
| `id` | Id | |
| `created` | UTCDate | when they answered |
| `answeredBy` | Entity | `name`, `email`, `principalId` |
| `objectType`, `objectId` | String or null, Id or null | what was shared, in the owner's account |
| `name` | String | |
| `accepted` | Boolean | |
| `comment` | String or null | |

- **ShareInvitationAnswer/get**, **/changes**, **/query**: as above.
- **ShareInvitationAnswer/set**: only `destroy`, once it's been read.

## Push

Both type names are in `StateChange` objects, over EventSource, WebSocket and Web Push.

## With WebDAV

These are the same invitations and answers as in a person's WebDAV notification collection. Answering or removing one in either place does it in both.
