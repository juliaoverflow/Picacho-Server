<script>
  // Send As and Send on Behalf: the mailboxes an account may send as or on behalf of, and who may send as it.
  import { onMount } from 'svelte';
  import { get, post, del } from './api.js';
  import { toast } from './toast.svelte.js';
  import Icon from './Icon.svelte';

  let { id } = $props();
  let grants = $state([]);
  let delegates = $state([]);
  let address = $state('');
  let kind = $state('send_as');
  let copy = $state(false);
  let saving = $state(false);
  const KIND = { send_as: 'Send as', send_on_behalf: 'Send on behalf' };

  function show(d) {
    grants = d.grants ?? [];
    delegates = d.delegates ?? [];
  }
  onMount(() => {
    get(`/admin/accounts/${id}/delegations`).then(show).catch(() => {});
  });

  async function grant(e) {
    e?.preventDefault();
    saving = true;
    try {
      show(await post(`/admin/accounts/${id}/delegations`, { address: address.trim(), kind, copy_to_sent: copy }));
      toast.ok(`${KIND[kind]} ${address.trim()} granted.`);
      address = '';
      copy = false;
    } catch (err) {
      toast.error(err);
    } finally {
      saving = false;
    }
  }

  async function change(g, k) {
    try {
      show(await post(`/admin/accounts/${id}/delegations`, { address: g.address, kind: k }));
      toast.ok(`${g.address}: ${KIND[k].toLowerCase()}.`);
    } catch (err) {
      toast.error(err);
    }
  }

  async function setCopy(g, v) {
    try {
      show(await post(`/admin/accounts/${id}/delegations`, { address: g.address, kind: g.kind, copy_to_sent: v }));
      toast.ok(v ? `Sent mail is also filed in ${g.address}’s Sent folder.` : `Sent mail is no longer filed in ${g.address}’s Sent folder.`);
    } catch (err) {
      toast.error(err);
    }
  }

  async function revoke(g) {
    try {
      show(await del(`/admin/accounts/${g.account_id}/delegations/${g.id}`));
      toast.ok(`${g.delegate} can no longer send as ${g.address}.`);
    } catch (err) {
      toast.error(err);
    }
  }

  async function revokeDelegate(g) {
    try {
      await del(`/admin/accounts/${g.account_id}/delegations/${g.id}`);
      delegates = delegates.filter((x) => x.id !== g.id);
      toast.ok(`${g.delegate} can no longer send as ${g.address}.`);
    } catch (err) {
      toast.error(err);
    }
  }
</script>

<div class="card">
  <h3>Send as another mailbox</h3>
  <p class="sub">
    <strong>Send as</strong> lets this account send from another mailbox’s address as if it were its own.
    <strong>Send on behalf</strong> shows recipients this account sending on behalf of the mailbox, and bounces come back to this account.
    With <strong>Copy to its Sent</strong>, what this account sends is also kept in that mailbox’s Sent folder.
  </p>
  {#if grants.length}
    <table class="table">
      <thead><tr><th>Mailbox</th><th>Permission</th><th>Copy to its Sent</th><th></th></tr></thead>
      <tbody>
        {#each grants as g (g.id)}
          <tr>
            <td><span class="mono">{g.address}</span>{#if g.name}<span class="muted"> · {g.name}</span>{/if}{#if !g.live} <span class="chip" title="The mailbox is disabled; the permission counts again once it is enabled.">inactive</span>{/if}</td>
            <td>
              <select class="input" value={g.kind} onchange={(e) => change(g, e.currentTarget.value)} aria-label="Permission for {g.address}">
                <option value="send_as">Send as</option>
                <option value="send_on_behalf">Send on behalf</option>
              </select>
            </td>
            <td>
              {#if g.mailbox_account}
                <input type="checkbox" checked={g.copy_to_sent} onchange={(e) => setCopy(g, e.currentTarget.checked)} aria-label="File copies in {g.address}’s Sent folder" />
              {:else}<span class="muted small" title="An alias has no folders.">—</span>{/if}
            </td>
            <td class="right"><button class="icon-btn" onclick={() => revoke(g)} title="Remove" aria-label="Remove permission for {g.address}"><Icon name="trash" /></button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}<p class="muted small">This account sends only from its own addresses.</p>{/if}
  <form class="row" style="gap:8px;margin-top:10px" onsubmit={grant}>
    <input class="input" bind:value={address} placeholder="shared@example.com" aria-label="Mailbox address" required />
    <select class="input narrow" bind:value={kind} aria-label="Permission">
      <option value="send_as">Send as</option>
      <option value="send_on_behalf">Send on behalf</option>
    </select>
    <label class="small check"><input type="checkbox" bind:checked={copy} /> Copy to its Sent</label>
    <button class="btn" type="submit" disabled={saving || !address.trim()}>Grant</button>
  </form>
  {#if delegates.length}
    <h4>Who can send as this account</h4>
    <ul class="plain">
      {#each delegates as g (g.id)}
        <li><span class="mono">{g.delegate}</span> <span class="chip">{KIND[g.kind]}</span> <button class="btn small ghost" onclick={() => revokeDelegate(g)}>Remove</button></li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .narrow { max-width: 170px; }
  .right { text-align: right; }
  .check { display: flex; align-items: center; gap: 4px; white-space: nowrap; }
  h4 { margin: 16px 0 0; font-size: 13px; }
  .plain { list-style: none; padding: 0; margin: 8px 0 0; display: grid; gap: 6px; }
</style>
