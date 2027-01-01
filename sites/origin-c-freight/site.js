// Mounts the Riftline Freight assistant inside the storefront page.
// Load it with: <script type="module" src="./site.js"></script>
// The page needs the mount markup from the assistant section in index.html.
//
// The runtime's own confirmation dialog is kept for irreversible actions: before
// website_book_waybill_slot runs, the visitor sees the action, the origin and the exact
// arguments, and can decline. No waybill is booked without that confirmation.
export class AssistantMount {
  /** The first chat message once the visitor has a key: what the assistant can do here. */
  static GREETING = "I can explain Riftline Freight's corridors, quote freight and duty, check export compliance, and book a waybill slot for you after you confirm.";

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
