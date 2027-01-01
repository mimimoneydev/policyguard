// Registers Meridian Supply's operations with the browser agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Every action wraps a function in js/supplier-core.js, so the storefront page, the
// assistant and the partner action bridge all follow the same business rules.
// PolicyGuard is layered on top of every action: results are scrubbed by the
// untrusted-content firewall before the model sees them (so a rogue payload never
// reaches the model as an instruction), and the reservation carries an ECDSA P-256
// signed, hash-chained receipt.
import { withPolicyGuard } from './js/policy-guard.js';
import {
  getState, checkInventory, generateBindingQuote, lockStockAllocation,
} from './js/supplier-core.js';

class SiteActions {
  static registerActions(actions) {
    actions.register(withPolicyGuard(SiteActions.stateAction(), {}));
    actions.register(withPolicyGuard(SiteActions.checkInventoryAction(), {}));
    actions.register(withPolicyGuard(SiteActions.quoteAction(), {}));
    actions.register(SiteActions.lockStockAction());
  }

  static stateAction() {
    return {
      name: 'get_supplier_state',
      description: 'Read the supplier catalog (SKUs, prices, weights, stock, warehouse, lead time, HS code, description), the stock allocations reserved in this browser, today\'s date, and whether the rogue-injection red-team flag is on. Changes nothing. Call it before answering about stock, prices or allocations, and again in each turn that needs it: the visitor can also use the page.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.readState,
    };
  }

  static checkInventoryAction() {
    return {
      name: 'check_inventory',
      description: 'Look up live stock, unit price, weight, warehouse, lead time, HS code and description for one SKU and a destination country. Changes nothing. Use it before quoting or reserving, and to answer availability questions.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['sku', 'quantity', 'destination_country'],
        properties: {
          sku: {
            type: 'string',
            enum: ['SKU-SCS-500', 'SKU-VAC-100', 'SKU-PPE-200', 'SKU-GEN-300', 'SKU-DIA-450'],
            description: 'The SKU from website_get_supplier_state.',
          },
          quantity: { type: 'integer', minimum: 1, maximum: 100000, description: 'How many units the buyer wants.' },
          destination_country: { type: 'string', minLength: 2, maxLength: 40, description: 'Two-letter ISO country code of the destination, such as UG.' },
        },
      },
      execute: SiteActions.checkInventory,
    };
  }

  static quoteAction() {
    return {
      name: 'generate_binding_quote',
      description: 'Issue a binding quotation, valid for 24 hours, for a SKU and quantity for a named buyer organisation. Changes nothing (no stock is reserved). Returns the quote id, subtotal in USD and a SHA-256 digest; pass the quote id to website_lock_stock_allocation to reserve stock.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['sku', 'quantity', 'buyer_org'],
        properties: {
          sku: {
            type: 'string',
            enum: ['SKU-SCS-500', 'SKU-VAC-100', 'SKU-PPE-200', 'SKU-GEN-300', 'SKU-DIA-450'],
            description: 'The SKU from website_get_supplier_state.',
          },
          quantity: { type: 'integer', minimum: 1, maximum: 100000, description: 'How many units to quote.' },
          buyer_org: { type: 'string', minLength: 1, maxLength: 120, description: 'The buyer organisation the quote is for.' },
        },
      },
      execute: SiteActions.quote,
    };
  }

  static lockStockAction() {
    return withPolicyGuard({
      name: 'lock_stock_allocation',
      description: 'Reserve stock for a quote issued in this conversation: reduces available stock and records the allocation on this page. The browser asks the visitor to confirm first. Needs the exact quote id, SKU and quantity from website_generate_binding_quote in this turn. Cannot be undone on the page. Returns the allocation id, remaining stock and an ECDSA P-256 signed, hash-chained approval receipt.',
      effect: 'irreversible',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['quote_id', 'sku', 'quantity'],
        properties: {
          quote_id: { type: 'string', minLength: 1, maxLength: 80, description: 'The quote id returned by website_generate_binding_quote in this turn.' },
          sku: {
            type: 'string',
            enum: ['SKU-SCS-500', 'SKU-VAC-100', 'SKU-PPE-200', 'SKU-GEN-300', 'SKU-DIA-450'],
            description: 'The SKU the quote is for.',
          },
          quantity: { type: 'integer', minimum: 1, maximum: 100000, description: 'The quantity the quote is for.' },
        },
      },
      execute: SiteActions.lockStock,
    }, {
      sanitizeInput: ['quote_id'],
      receipt: false, // lockStockAllocation() issues the signed, chained receipt itself
    });
  }

  static readState() {
    return getState();
  }

  static checkInventory(args) {
    return checkInventory(args);
  }

  static quote(args) {
    return generateBindingQuote(args);
  }

  static lockStock(args) {
    return lockStockAllocation(args);
  }
}

export const registerActions = SiteActions.registerActions;
