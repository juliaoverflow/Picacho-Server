<script>
  import { onMount } from 'svelte';
  import { get, post, patch, del } from '../lib/api.js';
  import { liveSettings } from '../lib/settings.svelte.js';
  import { toast } from '../lib/toast.svelte.js';
  import { onCreate } from '../lib/ui.svelte.js';
  import { bytes, date } from '../lib/format.js';
  import { link } from '../lib/router.svelte.js';
  import Icon from '../lib/Icon.svelte';
  import Toggle from '../lib/Toggle.svelte';
  import SaveBar from '../lib/SaveBar.svelte';
  import Modal from '../lib/Modal.svelte';
  import Copy from '../lib/Copy.svelte';

  const s = liveSettings();
  const dav = $derived(s.data?.dav);
  const dir = $derived(s.data?.directory);
  const encrypted = $derived(!!s.meta?.storage?.encrypted);
  const ldapGroups = $derived.by(() => {
    const l = s.data?.auth?.ldap;
    if (!l?.enabled) return 'Needs LDAP sign-in, which is off.';
    if (l.user_dn_template) return 'Needs LDAP set to “Search, then bind”.';
    return null;
  });
  const FIELDS = [['name', 'Name'], ['email', 'Email'], ['aliases', 'Aliases'], ['groups', 'Groups'], ['phone', 'Phone'], ['given_name', 'Given name'], ['family_name', 'Family name'], ['nickname', 'Nickname'], ['photo', 'Photo'], ['address', 'Address'], ['website', 'Website'], ['birthday', 'Birthday'], ['organization', 'Organization'], ['title', 'Title'], ['department', 'Department']];
  const list = (v) => (v ?? []).join(', ');
  const parse = (t) => t.split(',').map((x) => x.trim()).filter(Boolean);
  let preview = $state({ account: '', busy: false, result: null });
  function addRule() {
    dir.rules = [...dir.rules, { viewers: [], members: [], fields: ['name', 'email'] }];
  }
  function toggleField(r, f) {
    r.fields = r.fields.includes(f) ? r.fields.filter((x) => x !== f) : [...r.fields, f];
  }
  async function runPreview(e) {
    e?.preventDefault();
    preview.busy = true;
    try {
      preview.result = await get(`/admin/directory/preview?account=${encodeURIComponent(preview.account.trim())}`);
    } catch (err) {
      toast.error(err);
      preview.result = null;
    } finally {
      preview.busy = false;
    }
  }
  let principals = $state([]);
  let accounts = $state([]);
  let server = $state(null);
  let loaded = $state(false);
  let query = $state('');
  let creating = $state(false);
  let draft = $state({});
  let editing = $state(null);
  let removing = $state(null);

  async function load() {
    try {
      [principals, accounts] = await Promise.all([get('/admin/dav/principals'), get('/admin/accounts').catch(() => [])]);
    } catch (e) {
      toast.error(e);
    } finally {
      loaded = true;
    }
  }
  onMount(() => {
    load();
    get('/admin/server').then((r) => (server = r)).catch(() => {});
  });

  const root = $derived(server?.dav?.root ?? `${location.origin}/dav/`);
  const linkedIds = $derived(new Set(principals.map((p) => p.account_id).filter(Boolean)));
  const free = $derived(accounts.filter((a) => !linkedIds.has(a.id)));
  const filtered = $derived(principals.filter((p) => `${p.username} ${p.display_name} ${p.email} ${p.linked_account ?? ''}`.toLowerCase().includes(query.toLowerCase())));
  const mb = (b) => Math.round(b / 1048576);

  function startCreate() {
    draft = { kind: 'standalone', username: '', password: '', display_name: '', email: '', account: free[0]?.email ?? '', own_password: false, quota_mb: dav?.default_quota_mb ?? '' };
    creating = true;
  }
  onCreate('dav', startCreate);

  async function create(e) {
    e?.preventDefault();
    const body = { quota_mb: draft.quota_mb === '' ? undefined : Number(draft.quota_mb) };
    if (draft.kind === 'linked') {
      body.account = draft.account;
      if (draft.own_password && draft.password) body.password = draft.password;
    } else {
      Object.assign(body, { username: draft.username.trim(), password: draft.password, display_name: draft.display_name, email: draft.email });
    }
    try {
      const p = await post('/admin/dav/principals', body);
      creating = false;
      toast.ok(`${p.username} can now use calendars, contacts and files.`);
      load();
    } catch (err) {
      toast.error(err);
    }
  }

  function startEdit(p) {
    editing = { p, display_name: p.display_name, email: p.email, quota_mb: mb(p.quota_bytes), active: p.active, password: '', clear_password: false, account: p.linked_account ?? '' };
  }
  async function saveEdit(e) {
    e?.preventDefault();
    const x = editing;
    const body = { display_name: x.display_name, email: x.email, quota_mb: Number(x.quota_mb) || 0, active: x.active };
    if (x.password) body.password = x.password;
    else if (x.clear_password) body.clear_password = true;
    if (x.account !== (x.p.linked_account ?? '')) body.account = x.account;
    try {
      await patch(`/admin/dav/principals/${encodeURIComponent(x.p.username)}`, body);
      toast.ok('Saved.');
      editing = null;
      load();
    } catch (err) {
      toast.error(err);
    }
  }
  async function remove() {
    try {
      const r = await del(`/admin/dav/principals/${encodeURIComponent(removing.username)}`);
      toast.ok(`${removing.username} deleted with ${r.objects} item${r.objects === 1 ? '' : 's'}. Stored files are removed by the next sweep.`);
      removing = null;
      load();
    } catch (e) {
      toast.error(e);
    }
  }
</script>

<div class="page"><div class="page-inner">
  <div class="page-head">
    <div><h1>Calendars &amp; contacts</h1><p class="muted" style="margin:6px 0 0">CalDAV, CardDAV and WebDAV files. Mail accounts can share their sign-in, or you can add DAV-only users.</p></div>
    <span class="spacer"></span>
    <button class="btn primary" onclick={startCreate}><Icon name="plus" size={16} /> New DAV user</button>
  </div>

  <div class="card">
    <h3>Addresses for apps</h3>
    <p class="sub">Most apps only need the server address and discover the rest. Use the full URLs when an app asks for them.</p>
    <div class="urls">
      {#each [['Server', root], ['CalDAV', server?.dav?.caldav ?? `${location.origin}/.well-known/caldav`], ['CardDAV', server?.dav?.carddav ?? `${location.origin}/.well-known/carddav`]] as [l, u]}
        <span class="muted small">{l}</span><code class="truncate">{u}</code><Copy value={u} />
      {/each}
    </div>
  </div>

  <div class="card">
    <div class="row"><h3>Users</h3><span class="count">{principals.length}</span><span class="spacer"></span><input class="input" style="max-width:240px" placeholder="Search" aria-label="Search users" bind:value={query} /></div>
    {#if filtered.length}
      <table class="table" style="margin-top:10px">
        <thead><tr><th>User</th><th>Sign-in</th><th>Files</th><th>Created</th><th></th></tr></thead>
        <tbody>
          {#each filtered as p (p.id)}
            <tr class:off={!p.active}>
              <td><strong class="mono">{p.username}</strong>{#if !p.active} <span class="chip danger">Disabled</span>{/if}<div class="muted small">{p.display_name}{p.email && p.email !== p.username ? ` · ${p.email}` : ''}</div></td>
              <td>
                {#if p.account_id}<a href="/accounts/{p.account_id}" use:link class="chip accent">Mail account</a>{#if p.has_password} <span class="chip">+ DAV password</span>{/if}
                {:else}<span class="chip">Standalone</span>{/if}
              </td>
              <td>{bytes(p.used_bytes)}{p.quota_bytes ? ` of ${bytes(p.quota_bytes)}` : ''}</td>
              <td class="muted">{date(p.created_at)}</td>
              <td class="actions">
                <Copy value="{root}calendars/{p.username}/" label="Copy CalDAV URL" />
                <button class="btn small" onclick={() => startEdit(p)}>Edit</button>
                <button class="icon-btn" onclick={() => (removing = p)} aria-label="Delete {p.username}" title="Delete"><Icon name="trash" size={16} /></button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else if loaded}
      <p class="muted small" style="margin-top:10px">{query ? 'No matches.' : 'No DAV users yet.'}</p>
    {/if}
  </div>

  {#if dav}
    <div class="card">
      <h3>Settings</h3>
      <Toggle bind:checked={dav.enabled} label="Serve calendars, contacts and files" hint="Turn off to answer /dav/ with 404." />
      <Toggle bind:checked={dav.mail_accounts} label="Every mail account gets calendars and contacts" hint="Created on first use with the mail password or an app password." disabled={!dav.enabled} />
      <Toggle bind:checked={dav.create_defaults} label="Create a default calendar and address book" disabled={!dav.enabled} />
      <Toggle bind:checked={dav.free_busy_lookup} label="Let people see when others here are busy" hint="Calendar apps can look up busy times (never event details) of other mailboxes on this server when scheduling." disabled={!dav.enabled} />
      <Toggle bind:checked={dav.server_scheduling} label="Send invitations for calendar apps" hint="When someone saves an event with guests, this server invites them, sends updates and cancellations, and passes answers back: straight into calendars here, by email from the organizer's address to everyone else. Apps that support it (RFC 6638) then stop emailing invitations themselves." disabled={!dav.enabled} />
      <Toggle bind:checked={dav.sharing} label="Let people share calendars and address books" hint="Owners can give others here read, read-write or free/busy access from calendar apps (WebDAV ACL) and JMAP. Turning it off hides what's shared without forgetting it." disabled={!dav.enabled} />
      <Toggle bind:checked={dav.ask_before_sharing} label="Ask people before sharing with them" hint="For calendars and address books. They get an invitation to accept first, which their app must show." disabled={!dav.enabled || !dav.sharing} />
      <Toggle bind:checked={dav.delegates_manage_calendars} label="Let delegates manage calendars" hint="Delegates who can edit may also add, rename, delete and share the owner's calendars." disabled={!dav.enabled || !dav.sharing} />
      <Toggle bind:checked={dav.zero_access_sharing} label="Show shared zero-access calendars in calendar apps" hint="Calendars and address books zero-access accounts share with each other then work over CalDAV and CardDAV, when both people use Open mode." disabled={!dav.enabled || !dav.sharing} />
      <Toggle bind:checked={dav.file_sharing} label="Let people share folders" hint="Owners can let others here read, or read and change, a folder of their files. What others add counts against the owner's quota." disabled={!dav.enabled || !dav.sharing} />
      {#if dav.file_sharing}
        <label class="field" style="margin-top:10px"><span>Groups folders can be shared with</span>
          <input class="input" value={list(dav.file_sharing_groups)} onchange={(e) => (dav.file_sharing_groups = parse(e.target.value))} placeholder="family, team" disabled={!dav.enabled || !dav.sharing} />
          <span class="hint">Comma-separated. Groups set on accounts here count. Everyone who can share sees these names.</span></label>
        <Toggle bind:checked={dav.file_sharing_ldap_groups} label="Count LDAP groups with these names" hint={ldapGroups ?? 'The directory is asked for people by their mailbox address. Someone taken out of a group there keeps access for up to 5 minutes.'} disabled={!dav.enabled || !dav.sharing || (!!ldapGroups && !dav.file_sharing_ldap_groups)} />
        <label class="field" style="margin-top:10px"><span>Count single sign-on groups for (hours)</span>
          <input class="input" type="number" min="0" max="720" bind:value={dav.file_sharing_sso_hours} disabled={!dav.enabled || !dav.sharing} />
          <span class="hint">0: they don't count. Someone removed from a group at the provider keeps access to what's shared with it for up to this long. Members who don't sign in there again within this time lose access until they do.</span></label>
      {/if}
      <Toggle bind:checked={dav.public_links} label="Let people share files by public link" hint="Mail apps that support Nextcloud (such as Picacho) can upload large attachments to someone's files and send a read-only download link instead. Anyone with a link can download that file until the link expires. Turning it off stops every link at once." disabled={!dav.enabled} />
      {#if dav.public_links}
        <Toggle bind:checked={dav.public_folder_links} label="Links to folders too" hint="Such a link also shows what's added to the folder later." disabled={!dav.enabled} />
        <Toggle bind:checked={dav.public_links_kept} label="Show links' addresses again" hint={encrypted ? 'Apps can then show the address of a link made earlier. Addresses are kept encrypted: whoever has the database and the storage key can use the links. Turning it off forgets them.' : 'Needs storage encryption, which is off.'} disabled={!dav.enabled || (!encrypted && !dav.public_links_kept)} />
        <div class="grid2" style="margin-top:10px">
          <label class="field"><span>Links last (days)</span><input class="input" type="number" min="1" max={dav.link_max_days} bind:value={dav.link_default_days} disabled={!dav.enabled} /><span class="hint">When the app doesn't choose.</span></label>
          <label class="field"><span>Longest a link may last (days)</span><input class="input" type="number" min="1" max="3650" bind:value={dav.link_max_days} disabled={!dav.enabled} /><span class="hint">Every link expires.</span></label>
        </div>
      {/if}
      <div class="grid2" style="margin-top:10px">
        <label class="field"><span>Default file quota (MB)</span><input class="input" type="number" min="0" bind:value={dav.default_quota_mb} /><span class="hint">0 means unlimited.</span></label>
        <label class="field"><span>Largest uploaded file (MB)</span><input class="input" type="number" min="1" value={mb(dav.max_resource_bytes)} onchange={(e) => (dav.max_resource_bytes = Math.max(1, Number(e.target.value)) * 1048576)} /></label>
      </div>
    </div>
  {/if}

  {#if dir}
    <div class="card">
      <h3>Contact directory</h3>
      <p class="sub">A read-only “Directory” address book in each person’s contacts app, listing the people they may see. Groups and contact details come from single sign-on or the LDAP directory at each sign-in (see Sign-in &amp; access), or are set per account. Administrators see everyone with every field.</p>
      <Toggle bind:checked={dir.enabled} label="Show the contact directory" hint="Off: nobody gets the directory book." disabled={!dav?.enabled} />
      <Toggle bind:checked={dir.search_only} label="Search only" hint="For many people: apps that can, search the directory instead of downloading it." disabled={!dir.enabled} />
      <label class="field" style="margin-top:10px"><span>Groups that see everyone</span>
        <input class="input" value={list(dir.full_access_groups)} onchange={(e) => (dir.full_access_groups = parse(e.target.value))} placeholder="staff, helpdesk" disabled={!dir.enabled} />
        <span class="hint">Comma-separated. Members see every person and every field, like administrators.</span></label>
      <div class="row" style="margin-top:14px"><h4 style="margin:0">Rules</h4><span class="spacer"></span><button class="btn small" onclick={addRule} disabled={!dir.enabled}><Icon name="plus" size={14} /> Add rule</button></div>
      {#if !dir.rules.length}<p class="muted small">No rules: people who don’t see everyone see nobody.</p>{/if}
      {#each dir.rules as r, i}
        <div class="rule">
          <div class="grid2">
            <label class="field"><span>Members of</span><input class="input" value={list(r.viewers)} onchange={(e) => (r.viewers = parse(e.target.value))} placeholder="family" /></label>
            <label class="field"><span>see members of</span><input class="input" value={list(r.members)} onchange={(e) => (r.members = parse(e.target.value))} placeholder="family" /><span class="hint">* means everyone.</span></label>
          </div>
          <div class="fields">
            {#each FIELDS as [f, label]}
              <label class="check"><input type="checkbox" checked={r.fields.includes(f)} onchange={() => toggleField(r, f)} /> {label}</label>
            {/each}
          </div>
          <button class="icon-btn" onclick={() => (dir.rules = dir.rules.filter((_, j) => j !== i))} aria-label="Remove rule" title="Remove rule"><Icon name="trash" size={16} /></button>
        </div>
      {/each}
      <form class="row" style="margin-top:14px;gap:8px" onsubmit={runPreview}>
        <input class="input" style="max-width:280px" placeholder="someone@example.com" aria-label="Account to preview" bind:value={preview.account} list="dir-accounts" />
        <datalist id="dir-accounts">{#each accounts as a}<option value={a.email}></option>{/each}</datalist>
        <button class="btn" type="submit" disabled={!preview.account.trim() || preview.busy}>Preview</button>
        <span class="hint">Uses the saved rules.</span>
      </form>
      {#if preview.result}
        <div style="margin-top:10px">
          {#if !preview.result.enabled}<p class="muted small">The directory is off.</p>
          {:else}
            {#if preview.result.hidden_by_own_book}<p class="small">This person has their own address book named “directory”, which takes its place. Rename or remove it to show the directory.</p>{/if}
            <p class="small">{preview.result.account.email}{preview.result.account.groups.length ? ` (groups: ${preview.result.account.groups.join(', ')})` : ' (no groups)'} sees {preview.result.people.length} {preview.result.people.length === 1 ? 'person' : 'people'}{preview.result.full_access ? ', with every field' : ''}.</p>
            {#if preview.result.people.length}
              <table class="table"><thead><tr><th>Person</th><th>Fields shown</th></tr></thead><tbody>
                {#each preview.result.people as x}
                  <tr><td>{x.person.name || x.person.email || `Account ${x.person.id}`}{#if x.person.phone}<div class="muted small">{x.person.phone.join(', ')}</div>{/if}</td><td class="muted small">{x.fields.join(', ') || 'none (name hidden)'}</td></tr>
                {/each}
              </tbody></table>
            {/if}
          {/if}
        </div>
      {/if}
    </div>
  {/if}
  {#if dav}<SaveBar {s} />{/if}
</div></div>

<Modal title="New DAV user" bind:open={creating} width={520}>
  <form id="new-principal" onsubmit={create} style="display:grid;gap:14px">
    <div class="segmented">
      <button type="button" class:on={draft.kind === 'standalone'} onclick={() => (draft.kind = 'standalone')}>DAV only</button>
      <button type="button" class:on={draft.kind === 'linked'} onclick={() => (draft.kind = 'linked')}>For a mail account</button>
    </div>
    {#if draft.kind === 'linked'}
      <label class="field"><span>Mail account</span>
        <select class="input" bind:value={draft.account} required>{#each free as a}<option value={a.email}>{a.email}</option>{/each}</select>
        {#if !free.length}<span class="hint">Every account already has calendars and contacts.</span>{/if}
      </label>
      <Toggle bind:checked={draft.own_password} label="Give it a separate DAV password" hint="Otherwise apps sign in with the mail password or an app password." />
      {#if draft.own_password}<label class="field"><span>DAV password</span><input class="input" type="password" autocomplete="new-password" bind:value={draft.password} required /></label>{/if}
    {:else}
      <div class="grid2">
        <label class="field"><span>User name</span><input class="input mono" bind:value={draft.username} placeholder="frontdesk" required autofocus /><span class="hint">Not an email address on this server.</span></label>
        <label class="field"><span>Password</span><input class="input" type="password" autocomplete="new-password" bind:value={draft.password} required /></label>
        <label class="field"><span>Display name</span><input class="input" bind:value={draft.display_name} placeholder="Front desk" /></label>
        <label class="field"><span>Email (for invitations)</span><input class="input" type="email" bind:value={draft.email} placeholder="Optional" /></label>
      </div>
    {/if}
    <label class="field" style="max-width:220px"><span>File quota (MB)</span><input class="input" type="number" min="0" bind:value={draft.quota_mb} /></label>
  </form>
  {#snippet footer()}
    <button class="btn" onclick={() => (creating = false)}>Cancel</button>
    <button class="btn primary" type="submit" form="new-principal" disabled={draft.kind === 'linked' && !free.length}>Create</button>
  {/snippet}
</Modal>

<Modal title="Edit {editing?.p.username ?? ''}" open={!!editing} width={520} onclose={() => (editing = null)}>
  {#if editing}
    <form id="edit-principal" onsubmit={saveEdit} style="display:grid;gap:14px">
      <div class="grid2">
        <label class="field"><span>Display name</span><input class="input" bind:value={editing.display_name} /></label>
        <label class="field"><span>Email</span><input class="input" type="email" bind:value={editing.email} /></label>
        <label class="field"><span>File quota (MB)</span><input class="input" type="number" min="0" bind:value={editing.quota_mb} /></label>
        <label class="field"><span>Linked mail account</span>
          <select class="input" bind:value={editing.account}>
            <option value="">None (DAV only)</option>
            {#if editing.p.linked_account}<option value={editing.p.linked_account}>{editing.p.linked_account}</option>{/if}
            {#each free as a}<option value={a.email}>{a.email}</option>{/each}
          </select>
        </label>
      </div>
      <label class="field"><span>{editing.p.has_password ? 'New DAV password' : 'DAV password'}</span><input class="input" type="password" autocomplete="new-password" bind:value={editing.password} placeholder={editing.p.has_password ? 'Unchanged' : editing.account ? 'None: uses the mail password' : 'Required'} /></label>
      {#if editing.p.has_password && editing.account && !editing.password}
        <Toggle bind:checked={editing.clear_password} label="Remove the separate DAV password" hint="Apps then sign in with the mail password or an app password." />
      {/if}
      <Toggle bind:checked={editing.active} label="Active" />
    </form>
  {/if}
  {#snippet footer()}
    <button class="btn" onclick={() => (editing = null)}>Cancel</button>
    <button class="btn primary" type="submit" form="edit-principal">Save</button>
  {/snippet}
</Modal>

<Modal title="Delete {removing?.username ?? ''}?" open={!!removing} width={440} onclose={() => (removing = null)}>
  <p>This deletes its calendars, address books and files. It can’t be undone.{removing?.account_id ? ' The mail account is not affected.' : ''}</p>
  {#snippet footer()}
    <button class="btn" onclick={() => (removing = null)}>Cancel</button>
    <button class="btn danger" onclick={remove}>Delete</button>
  {/snippet}
</Modal>

<style>
  .urls { display: grid; grid-template-columns: 80px minmax(0, 1fr) auto; gap: 6px 12px; align-items: center; }
  .actions { display: flex; gap: 6px; justify-content: flex-end; align-items: center; }
  tr.off td { opacity: 0.7; }
  .rule { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px 12px; align-items: start; padding: 12px 0; border-top: 1px solid var(--border, rgba(127,127,127,.2)); }
  .rule .fields { grid-column: 1; display: flex; flex-wrap: wrap; gap: 6px 14px; }
  .rule .icon-btn { grid-column: 2; grid-row: 1; }
  .check { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; }
</style>
