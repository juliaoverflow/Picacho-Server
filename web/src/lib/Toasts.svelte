<script>
  import { toast } from './toast.svelte.js';
  import Icon from './Icon.svelte';

  let box = $state();
  // Shown again for each toast: the last popover shown is above any open dialog.
  $effect(() => {
    if (box.matches(':popover-open')) box.hidePopover();
    if (toast.items.length) box.showPopover();
  });
</script>

<div bind:this={box} popover="manual" class="toasts" aria-live="polite">
  {#each toast.items as t (t.id)}
    <div class="toast fade-in" class:error={t.kind === 'error'}>
      <Icon name={t.kind === 'error' ? 'alert' : 'check'} size={16} />
      <span>{t.message}</span>
    </div>
  {/each}
</div>

<style>
  .toasts { position: fixed; inset: auto auto 18px 50%; transform: translateX(-50%); margin: 0; padding: 0; border: 0; background: none; overflow: visible; pointer-events: none; }
  .toasts:popover-open { display: grid; gap: 8px; }
  .toast { display: flex; align-items: center; gap: 10px; padding: 10px 16px; border-radius: 10px; background: var(--text); color: var(--bg); box-shadow: var(--shadow); font-size: 14px; max-width: min(520px, calc(100vw - 32px)); }
  .toast.error { background: var(--danger); color: #fff; }
</style>
