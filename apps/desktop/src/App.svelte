<script lang="ts">
  import {
    getStatus,
    openMoltisUi,
    restartService,
    startService,
    stopService,
    type ServiceStatus
  } from './lib/moltis';

  let status = $state<ServiceStatus>({
    running: false,
    pid: null,
    url: 'https://127.0.0.1:57791',
    lastError: null
  });
  let isBusy = $state(false);
  let notice = $state<string | null>(null);
  let shellElement = $state<HTMLElement | null>(null);

  $effect(() => {
    void refresh();
    const interval = window.setInterval(() => {
      void refresh(false);
    }, 1600);

    return () => window.clearInterval(interval);
  });

  $effect(() => {
    if (!shellElement) {
      return;
    }

    const handleShellClick = (event: MouseEvent) => {
      const target = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-action]') : null;
      if (!target) {
        return;
      }

      if (target.dataset.action === 'start') {
        void runAction(startService, 'Nexa gateway started');
      } else if (target.dataset.action === 'stop') {
        void runAction(stopService, 'Nexa gateway stopped');
      } else if (target.dataset.action === 'restart') {
        void runAction(restartService, 'Nexa gateway restarted');
      } else if (target.dataset.action === 'open-ui') {
        void openMoltisUi();
      }
    };

    shellElement.addEventListener('click', handleShellClick);

    return () => {
      shellElement?.removeEventListener('click', handleShellClick);
    };
  });

  async function refresh(showNotice = false) {
    try {
      status = await getStatus();
      if (showNotice) {
        notice = 'Status refreshed';
      }
    } catch (error) {
      notice = error instanceof Error ? error.message : String(error);
    }
  }

  async function runAction(action: () => Promise<ServiceStatus>, message: string) {
    isBusy = true;
    notice = null;
    try {
      status = await action();
      notice = message;
    } catch (error) {
      notice = error instanceof Error ? error.message : String(error);
      await refresh(false);
    } finally {
      isBusy = false;
    }
  }
</script>

<main bind:this={shellElement} class="shell">
  <section class="hero">
    <div class="copy">
      <div class="eyebrow">
        <span class="pulse" class:online={status.running}></span>
        Nexa Desktop
      </div>
      <div class="brand-lockup" aria-label="Nexa">
        <div class="orbital-mark">
          <span></span>
        </div>
        <strong>Nexa</strong>
      </div>
      <h1>Actions, without token burn.</h1>
      <p>
        Nexa is your local agent gateway for WhatsApp, channels, tools, scheduling,
        memory and remote tasks. Aura is wired in as the local LLM provider, so everyday
        automation runs without external API tokens by default.
      </p>
      <div class="actions">
        <button class="primary" disabled={isBusy || status.running} data-action="start">
          Start
        </button>
        <button disabled={isBusy || !status.running} data-action="stop">
          Stop
        </button>
        <button disabled={isBusy} data-action="restart">
          Restart
        </button>
      </div>
    </div>

    <aside class="status">
      <span class="label">Gateway</span>
      <strong class:running={status.running}>{status.running ? 'Running' : 'Stopped'}</strong>
      <div class="facts">
        <div>
          <span>PID</span>
          <b>{status.pid ?? '—'}</b>
        </div>
        <div>
          <span>URL</span>
          <b>{status.url}</b>
        </div>
        <div>
          <span>LLM</span>
          <b>Aura local</b>
        </div>
      </div>
    </aside>
  </section>

  <section class="panel">
    <div>
      <span class="label">Channels</span>
      <h2>WhatsApp setup</h2>
      <p>
        Open the Nexa interface inside its own desktop window, then go to
        Settings > Channels > Add Channel > WhatsApp and scan the linked-device QR code.
      </p>
    </div>
    <button class="primary" disabled={!status.running} data-action="open-ui">
      Open Nexa UI
    </button>
    {#if notice}
      <p class="notice">{notice}</p>
    {/if}
    {#if status.lastError}
      <p class="error">{status.lastError}</p>
    {/if}
  </section>
</main>
