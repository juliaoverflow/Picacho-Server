<script>
  import { untrack } from 'svelte';

  // A textarea bound to a string array: one entry per line (commas and spaces also split).
  let { value = $bindable([]), label, hint = '', placeholder = '', rows = 2 } = $props();
  let text = $state('');
  const parse = (t) => t.split(/[\n,\s]+/).filter(Boolean);
  // Only when the list changed elsewhere: rewriting the text while someone types eats the separators.
  $effect(() => {
    const list = value ?? [];
    if (list.join('\n') !== parse(untrack(() => text)).join('\n')) text = list.join('\n');
  });
</script>

<label class="field">
  <span>{label}</span>
  <textarea class="input mono" {rows} {placeholder} bind:value={text} oninput={() => (value = parse(text))}></textarea>
  {#if hint}<span class="hint">{hint}</span>{/if}
</label>
