// Registers the PolicyGuard Buyer Desk's operations with the browser runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// The site is a conformant MVP 0.3 site: these are ordinary site actions. PolicyGuard
// is layered on top of every action with withPolicyGuard():
//  - every result is scrubbed by the untrusted-content firewall before the model sees it
//  - authorize_commitment also scrubs its untrusted text arguments and re-runs the
//    declarative policy gate against the visitor's ceilings before anything is recorded
//  - a successful authorization carries an ECDSA P-256 signed receipt, hash-chained to
//    the previous receipt (see buyer-core.js)
// The partner networks are called by the runtime itself, on the visitor's key, after
// the visitor agrees on the consent card.
import { withPolicyGuard } from './js/policy-guard.js';
import {
  getState, evaluatePolicy, validatePeerSpec, authorizeCommitment,
} from './js/buyer-core.js';

class SiteActions {
  static registerActions(actions) {
    actions.register(withPolicyGuard(SiteActions.stateAction(), {}));
    actions.register(withPolicyGuard(SiteActions.policyAction(), {}));
    actions.register(withPolicyGuard(SiteActions.peerSpecAction(), {}));
    actions.register(SiteActions.authorizeAction());
  }

  static stateAction() {
    return {
      name: 'get_buyer_state',
      description: 'Read the buyer\'s policy ceilings (max budget in USD, max transit days), the two partner network URLs, the RFQ presets, the authorizations already signed in this browser, the recent PolicyGuard events, the security layer description and today\'s date. Changes nothing. Call it before answering about the policy, the peers or an authorization, and again in each turn that needs it: the visitor can also use the page.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.readState,
    };
  }

  static policyAction() {
    return {
      name: 'evaluate_policy_budget',
      description: 'Run the deterministic PolicyGuard check: evaluates the declarative procurement policy (budget ceiling, delivery SLA, export compliance) over a landed cost (goods + freight + duty) and a transit time. Returns allowed or blocked, the reasons and the per-rule findings. Changes nothing. Call it with the quote and freight numbers before authorizing any commitment.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['total_landed_cost_usd', 'transit_days'],
        properties: {
          total_landed_cost_usd: { type: 'number', minimum: 0, maximum: 100000000, description: 'Total landed cost in USD: goods subtotal + freight + duty.' },
          transit_days: { type: 'number', minimum: 0, maximum: 365, description: 'Transit time in days from the freight quote.' },
          compliance_granted: { type: 'boolean', description: 'Whether export compliance was granted. Leave it out when it was granted.' },
        },
      },
      execute: SiteActions.policy,
    };
  }

  static peerSpecAction() {
    return {
      name: 'validate_peer_spec',
      description: 'PolicyGuard peer lint and untrusted-content scan: reads a configured partner\'s public agent-manifest.json and network definition, checks that the network lists its agents and front agent, computes SHA-256 fingerprints, and scans the partner\'s public catalog text with the firewall (bidi overrides, zero-width characters, Unicode tag characters, instruction-override and exfiltration phrases), returning the sanitized descriptions and the vectors found. Changes nothing. Only the partner origins from website_get_buyer_state are accepted; any other URL is refused without a request.',
      effect: 'read',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['peer_url'],
        properties: {
          peer_url: { type: 'string', minLength: 8, maxLength: 300, description: 'A configured partner URL from website_get_buyer_state, such as http://localhost:3002 or its network URL.' },
        },
      },
      execute: SiteActions.peerSpec,
    };
  }

  static authorizeAction() {
    // PolicyGuard layer on top of the plain site action:
    //  - sanitizeInput: the reference and summary come from the model and may echo
    //    untrusted peer text; hidden controls and instruction phrases are stripped first.
    //  - gate: re-runs the declarative policy document against the current ceilings, so a
    //    blocked amount is refused even if the model skipped website_evaluate_policy_budget.
    //  - sanitizeResult: default on — the returned record is scrubbed before the model reads it.
    //  - receipt: false, because authorizeCommitment() issues the signed, chained receipt.
    return withPolicyGuard({
      name: 'authorize_commitment',
      description: 'Record the buyer\'s human authorization for a procurement commitment, after the PolicyGuard check passed. The browser asks the visitor to confirm first. Needs the reference (such as the supplier quote id), the total landed cost in USD, the transit days being authorized and a short summary. Pass the supplier quote digest and the freight route id from the partner replies when you have them: the signed receipt then commits to those partner digests and to the policy document digest. PolicyGuard re-checks the total and transit days against the policy ceilings and refuses a blocked amount. Cannot be undone on the page. Returns the authorization (approval) id, its ECDSA P-256 signature, key_id, policy_digest, evidence, chain position and digest.',
      effect: 'irreversible',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['reference', 'total_usd', 'transit_days', 'summary'],
        properties: {
          reference: { type: 'string', minLength: 1, maxLength: 80, description: 'Reference for the commitment, such as the supplier quote id.' },
          total_usd: { type: 'number', minimum: 0.01, maximum: 100000000, description: 'Total landed cost in USD the visitor is authorizing.' },
          transit_days: { type: 'number', minimum: 0, maximum: 365, description: 'Transit time in days the visitor is authorizing, from the freight quote.' },
          summary: { type: 'string', minLength: 1, maxLength: 400, description: 'One or two sentences on what is being authorized, for the audit record.' },
          supplier_quote_digest: { type: 'string', minLength: 64, maxLength: 64, description: 'Optional: the 64-character SHA-256 quote_digest the supplier returned with its binding quote (lower-case hex).' },
          freight_route_id: { type: 'string', minLength: 3, maxLength: 80, description: 'Optional: the freight route id the freight quote was calculated on, such as CRT-MBA-KLA-01.' },
        },
      },
      execute: SiteActions.authorize,
    }, {
      sanitizeInput: ['reference', 'summary'],
      gate: (args) => evaluatePolicy({
        total_landed_cost_usd: args.total_usd,
        transit_days: args.transit_days,
      }),
      receipt: false,
    });
  }

  static readState() {
    return getState();
  }

  static policy(args) {
    return evaluatePolicy(args);
  }

  static peerSpec(args) {
    return validatePeerSpec(args);
  }

  static authorize(args) {
    return authorizeCommitment(args);
  }
}

export const registerActions = SiteActions.registerActions;
