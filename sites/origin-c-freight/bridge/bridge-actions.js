// Actions this site shares with other agent sites through its action bridge.
// bridge/agent-manifest.json loads this module in the hidden bridge frame, which has
// no storefront page. It registers the same read actions as site-actions.js, under
// the same names and with the same input schemas, so the network's instructions fit
// both. The waybill booking stays on this site's own page and chat.
import { withPolicyGuard } from '../js/policy-guard.js';
import { getState, calculateFreightAndDuty, verifyExportCompliance } from '../js/freight-core.js';

/** The buyer orchestrator origin allowed to call these reads. */
const CALLERS = ["https://policyguard-buyer.vercel.app"];

class BridgeActions {
  static registerActions(actions) {
    // PolicyGuard layer: every read shared across origins is scrubbed by the
    // untrusted-content firewall before the partner's model sees it.
    actions.register(withPolicyGuard(BridgeActions.stateAction(), {}));
    actions.register(withPolicyGuard(BridgeActions.freightAction(), {}));
    actions.register(withPolicyGuard(BridgeActions.complianceAction(), {}));
  }

  static stateAction() {
    return {
      name: 'get_freight_state',
      description: 'Read the corridor registry (route ids, ports, cities, transit days, base and per-kg freight rates, duty rates, required certificates), today\'s date and the public page facts. Changes nothing.',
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

  static freightAction() {
    return {
      name: 'calculate_freight_and_duty',
      description: 'Quote freight and customs duty for one corridor: freight = base rate + per-kg rate × weight, duty = cargo value × duty rate. Changes nothing.',
      effect: 'read',
      availability: 'bridge',
      callerOrigins: CALLERS,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['origin_port', 'destination_city', 'weight_kg', 'cargo_value_usd'],
        properties: {
          origin_port: { type: 'string', enum: ['Mombasa', 'Rotterdam', 'Dar es Salaam'], description: 'Origin port from get_freight_state.' },
          destination_city: { type: 'string', enum: ['Kampala', 'Nairobi', 'Juba', 'Dodoma'], description: 'Destination city from get_freight_state.' },
          weight_kg: { type: 'number', minimum: 0.1, maximum: 1000000, description: 'Total shipment weight in kilograms.' },
          cargo_value_usd: { type: 'number', minimum: 0, maximum: 100000000, description: 'Declared value of the goods in USD.' },
        },
      },
      execute: (args) => calculateFreightAndDuty(args),
    };
  }

  static complianceAction() {
    return {
      name: 'verify_export_compliance',
      description: 'Check an HS code and country pair for export clearance. Returns whether clearance is granted, the required certificates and the reason. Changes nothing.',
      effect: 'read',
      availability: 'bridge',
      callerOrigins: CALLERS,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['hs_code', 'origin_country', 'destination_country'],
        properties: {
          hs_code: { type: 'string', minLength: 4, maxLength: 12, description: 'HS code of the goods, such as 9026.20.' },
          origin_country: { type: 'string', minLength: 2, maxLength: 40, description: 'Two-letter ISO code of the origin country, such as KE.' },
          destination_country: { type: 'string', minLength: 2, maxLength: 40, description: 'Two-letter ISO code of the destination country, such as UG.' },
        },
      },
      execute: (args) => verifyExportCompliance(args),
    };
  }
}

export const registerActions = BridgeActions.registerActions;
