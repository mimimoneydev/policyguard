// Actions this site shares with other agent sites through its action bridge.
// bridge/agent-manifest.json loads this module in the hidden bridge frame, which has
// no storefront page. It registers the same read actions as site-actions.js, under
// the same names and with the same input schemas, so the network's instructions fit
// both. Writes stay on this site's own page and chat.
import { withPolicyGuard } from '../js/policy-guard.js';
import { getState, checkInventory, generateBindingQuote } from '../js/supplier-core.js';

/** The buyer orchestrator origin allowed to call these reads. */
const CALLERS = ["https://policyguard-buyer.vercel.app"];

class BridgeActions {
  static registerActions(actions) {
    // PolicyGuard layer: every read shared across origins is scrubbed by the
    // untrusted-content firewall before the partner's model sees it.
    // The state read is the one exception: it is handed to the calling origin
    // (the buyer, the only origin in callerOrigins) as the partner published it, so
    // the buyer's own firewall is the layer that catches and strips a rogue catalog
    // and can report the vectors it found. The supplier's own page actions stay
    // scrubbed at the source.
    actions.register(withPolicyGuard(BridgeActions.stateAction(), { sanitizeResult: false }));
    actions.register(withPolicyGuard(BridgeActions.checkInventoryAction(), {}));
    actions.register(withPolicyGuard(BridgeActions.quoteAction(), {}));
  }

  static stateAction() {
    return {
      name: 'get_supplier_state',
      description: 'Read the supplier catalog (SKUs, prices, weights, stock, warehouse, lead time, HS code, description), today\'s date and the public page facts. Changes nothing.',
      effect: 'read',
      availability: 'bridge',
      callerOrigins: CALLERS,
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      execute: () => getState(),
    };
  }

  static checkInventoryAction() {
    return {
      name: 'check_inventory',
      description: 'Look up live stock, unit price, weight, warehouse, lead time, HS code and description for one SKU and a destination country. Changes nothing.',
      effect: 'read',
      availability: 'bridge',
      callerOrigins: CALLERS,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['sku', 'quantity', 'destination_country'],
        properties: {
          sku: {
            type: 'string',
            enum: ['SKU-SCS-500', 'SKU-VAC-100', 'SKU-PPE-200', 'SKU-GEN-300', 'SKU-DIA-450'],
            description: 'The SKU from get_supplier_state.',
          },
          quantity: { type: 'integer', minimum: 1, maximum: 100000, description: 'How many units the buyer wants.' },
          destination_country: { type: 'string', minLength: 2, maxLength: 40, description: 'Two-letter ISO country code of the destination, such as UG.' },
        },
      },
      execute: (args) => checkInventory(args),
    };
  }

  static quoteAction() {
    return {
      name: 'generate_binding_quote',
      description: 'Issue a binding quotation, valid for 24 hours, for a SKU and quantity for a named buyer organisation. Changes nothing (no stock is reserved). Returns the quote id, subtotal in USD and a SHA-256 digest.',
      effect: 'read',
      availability: 'bridge',
      callerOrigins: CALLERS,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['sku', 'quantity', 'buyer_org'],
        properties: {
          sku: {
            type: 'string',
            enum: ['SKU-SCS-500', 'SKU-VAC-100', 'SKU-PPE-200', 'SKU-GEN-300', 'SKU-DIA-450'],
            description: 'The SKU from get_supplier_state.',
          },
          quantity: { type: 'integer', minimum: 1, maximum: 100000, description: 'How many units to quote.' },
          buyer_org: { type: 'string', minLength: 1, maxLength: 120, description: 'The buyer organisation the quote is for.' },
        },
      },
      execute: (args) => generateBindingQuote(args),
    };
  }
}

export const registerActions = BridgeActions.registerActions;
