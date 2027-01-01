// Registers Riftline Freight & Customs' operations with the browser agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Every action wraps a function in js/freight-core.js, so the storefront page, the
// assistant and the partner action bridge all follow the same business rules.
// PolicyGuard is layered on top of every action: results are scrubbed by the
// untrusted-content firewall before the model sees them, and the waybill booking
// carries an ECDSA P-256 signed, hash-chained receipt.
import { withPolicyGuard } from './js/policy-guard.js';
import {
  getState, calculateFreightAndDuty, verifyExportCompliance, bookWaybillSlot,
} from './js/freight-core.js';

class SiteActions {
  static registerActions(actions) {
    actions.register(withPolicyGuard(SiteActions.stateAction(), {}));
    actions.register(withPolicyGuard(SiteActions.freightAction(), {}));
    actions.register(withPolicyGuard(SiteActions.complianceAction(), {}));
    actions.register(SiteActions.waybillAction());
  }

  static stateAction() {
    return {
      name: 'get_freight_state',
      description: 'Read the corridor registry (route ids, ports, cities, transit days, base and per-kg freight rates, duty rates, required certificates), the reference data (WCO HS 2022 chapter titles and the dated USD FX snapshot), the waybills booked in this browser, today\'s date and the page facts. Changes nothing. Call it before answering about lanes, rates or bookings, and again in each turn that needs it: the visitor can also use the page.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.readState,
    };
  }

  static freightAction() {
    return {
      name: 'calculate_freight_and_duty',
      description: 'Quote freight and customs duty for one corridor: freight = base rate + per-kg rate × weight, duty = cargo value × duty rate. Returns route id, carrier lane, freight cost, duty, duty rate, transit days, and the local-currency reference conversion (live USD rate or dated snapshot). Changes nothing. Use the ports, cities and route ids from website_get_freight_state.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['origin_port', 'destination_city', 'weight_kg', 'cargo_value_usd'],
        properties: {
          origin_port: {
            type: 'string',
            enum: ['Mombasa', 'Rotterdam', 'Dar es Salaam'],
            description: 'Origin port from website_get_freight_state.',
          },
          destination_city: {
            type: 'string',
            enum: ['Kampala', 'Nairobi', 'Juba', 'Dodoma'],
            description: 'Destination city from website_get_freight_state.',
          },
          weight_kg: { type: 'number', minimum: 0.1, maximum: 1000000, description: 'Total shipment weight in kilograms.' },
          cargo_value_usd: { type: 'number', minimum: 0, maximum: 100000000, description: 'Declared value of the goods in USD.' },
        },
      },
      execute: SiteActions.calculateFreight,
    };
  }

  static complianceAction() {
    return {
      name: 'verify_export_compliance',
      description: 'Check an HS code and country pair for export clearance. Returns whether clearance is granted, the required certificates, the WCO HS 2022 chapter title for the code and the reason. Changes nothing.',
      effect: 'read',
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
      execute: SiteActions.compliance,
    };
  }

  static waybillAction() {
    return withPolicyGuard({
      name: 'book_waybill_slot',
      description: 'Book a waybill slot on a corridor for a declared cargo value and a reference, such as the buyer quote id. Records the booking on this page. The browser asks the visitor to confirm first. Cannot be undone on the page. Returns the waybill number, route, transit days and an ECDSA P-256 signed, hash-chained approval receipt.',
      effect: 'irreversible',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['route_id', 'cargo_value_usd', 'reference'],
        properties: {
          route_id: {
            type: 'string',
            enum: ['CRT-MBA-KLA-01', 'CRT-RTM-NBO-02', 'CRT-MBA-JBA-03', 'CRT-DAR-DOD-04'],
            description: 'Route id from website_get_freight_state or website_calculate_freight_and_duty.',
          },
          cargo_value_usd: { type: 'number', minimum: 0.01, maximum: 100000000, description: 'Declared value of the goods in USD.' },
          reference: { type: 'string', minLength: 1, maxLength: 80, description: 'Reference for the booking, such as the buyer quote id.' },
        },
      },
      execute: SiteActions.bookWaybill,
    }, {
      sanitizeInput: ['reference'],
      receipt: false, // bookWaybillSlot() issues the signed, chained receipt itself
    });
  }

  static readState() {
    return getState();
  }

  static calculateFreight(args) {
    return calculateFreightAndDuty(args);
  }

  static compliance(args) {
    return verifyExportCompliance(args);
  }

  static bookWaybill(args) {
    return bookWaybillSlot(args);
  }
}

export const registerActions = SiteActions.registerActions;
