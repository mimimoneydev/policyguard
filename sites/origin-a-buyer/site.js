// Mounts the PolicyGuard Buyer Desk assistant inside the dashboard page.
// Load it with: <script type="module" src="./site.js"></script>
// The page needs the mount markup from the assistant section in index.html.
//
// The runtime's own dialogs are kept: the consent card asks before any partner network
// is contacted, and the confirmation dialog asks before the irreversible
// website_authorize_commitment runs, showing the origin and the exact arguments.
export class AssistantMount {
  /** The first chat message once the visitor has a key: what the assistant can do here. */
  static GREETING = "I can plan an RFQ across Meridian Supply and Riftline Freight, check the landed cost against PolicyGuard ceilings, and authorize the commitment for you after you confirm.";

  static engine = null;

  /** Boot the runtime and report the result in the status line. */
  static async start() {
    const status = document.querySelector('#assistant-status');
    const siteBase = new URL('./', import.meta.url).href;
    try {
      const { boot } = await import('./runtime/index.js');
      const booted = await boot('#agent-app', {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL('runtime/sandbox-worker.js', siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      const needsKey = AssistantMount.needsKey(booted.engine);
      status.textContent = needsKey
        ? 'Assistant needs your AI provider key. Add it in AI model settings below.'
        : 'Assistant connected to this page.';
      if (!needsKey) AssistantMount.greet();
      return booted.engine;
    } catch (error) {
      status.textContent = 'The assistant could not load. You can still use the page directly.';
      console.error('Assistant startup failed', error);
      return null;
    }
  }

  /** True when the site uses a real model, does not pay for it, and has no key. */
  static needsKey(engine) {
    return !engine.mockLLM
      && !engine.publisherFundedLLM
      && (!engine.byokKey || engine.byokKey === 'demo');
  }

  /** Replace the runtime's general first chat message with GREETING. */
  static greet() {
    const first = document.querySelector('#ns-msgs .ns-msg.bot');
    if (first) first.textContent = AssistantMount.GREETING;
  }
}

if (typeof window !== 'undefined') {
  await AssistantMount.start();
}
