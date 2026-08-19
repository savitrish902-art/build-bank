import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { AnyCorsairInstance } from 'corsair';
import { listOperations, runReadonly } from 'corsair';
import { z } from 'zod';
import type { BaseMcpOptions } from './adapters.js';
import { formatGetSchemaResponse } from './schema-format.js';
import { formatRunScriptError, formatRunScriptResult } from './tool-result.js';

export {
	callToolResultToText,
	formatRunScriptError,
	formatRunScriptResult,
	isActionToolError,
	isAgentFacingActionMessage,
	toolErrorResult,
} from './tool-result.js';

export type CorsairToolDef = {
	name: string;
	description: string;
	shape: z.ZodRawShape;
	handler: (args: Record<string, unknown>) => Promise<CallToolResult>;
};

/**
 * A read-only view of the Corsair client handed to run_script scripts.
 * The runtime is dynamic (each enabled plugin adds its own top-level
 * namespace), so access is by property-key lookup rather than a closed type.
 */
type ScopedCorsair = Record<PropertyKey, unknown>;

/**
 * Namespaces that must not be visible to a run_script script, grouped by how
 * deep the object is. `top` namespaces sit on the Corsair client itself and
 * hold raw credentials (keys), database access (database), management and
 * tenant control (manage), permission transitions (permissions), and workflow
 * execution (workflows). The `plugin` level additionally hides `keys` and `db`.
 * Anything deeper is allowed structurally but is still wrapped read-only; the
 * permitted `api.*` surface relies on endpoint binding, which enforces readonly
 * mode and permission policy before an endpoint runs.
 */
const BLOCKED_NAMES = {
	top: new Set(['manage', 'keys', 'permissions', 'workflows', 'database']),
	plugin: new Set(['keys', 'db']),
	deep: new Set<string>([]),
} as const;

type ProxyDepth = keyof typeof BLOCKED_NAMES;

function nextProxyDepth(depth: ProxyDepth): ProxyDepth {
	return depth === 'top' ? 'plugin' : 'deep';
}

/**
 * Wraps an object in a read-only, access-scoped Proxy.
 *
 *  - blocked names return `undefined`
 *  - writes, deletes, and `defineProperty` are silently ignored, so a script
 *    can never mutate the live Corsair client
 *  - object values are wrapped recursively so nested members (for example
 *    `corsair.github.api`) are read-only too
 *  - functions are returned as-is so the permitted `api.*` methods stay
 *    callable
 */
function makeScopedProxy(target: object, depth: ProxyDepth): object {
	const blocked = BLOCKED_NAMES[depth];
	const childDepth = nextProxyDepth(depth);

	const isBlocked = (prop: PropertyKey): boolean =>
		typeof prop === 'symbol' || (typeof prop === 'string' && blocked.has(prop));

	// Read a property with scoping applied, shared by the get and
	// getOwnPropertyDescriptor traps so both return the same proxied value.
	const readScoped = (t: object, prop: PropertyKey): unknown => {
		if (isBlocked(prop)) return undefined;

		// Wrap withTenant so a tenant client is scoped the same way.
		if (prop === 'withTenant') {
			const original = (t as ScopedCorsair)[prop];
			if (typeof original === 'function') {
				return (tenantId: string) =>
					createScopedCorsairProxy(original.call(t as ScopedCorsair, tenantId));
			}
		}

		const value = (t as ScopedCorsair)[prop];

		// Recurse into object namespaces; keep functions callable.
		if (
			typeof value === 'object' &&
			value !== null &&
			typeof value !== 'function' &&
			!Array.isArray(value)
		) {
			return makeScopedProxy(value as object, childDepth);
		}

		return value;
	};

	return new Proxy(target, {
		get(t, prop) {
			return readScoped(t, prop);
		},
		// Read-only: silently reject any mutation so the live client stays
		// intact even when a script assigns to the scoped object it sees.
		set() {
			return true;
		},
		deleteProperty() {
			return true;
		},
		defineProperty() {
			return true;
		},
		ownKeys(t) {
			return Reflect.ownKeys(t).filter((k) => !isBlocked(k));
		},
		getOwnPropertyDescriptor(t, prop) {
			if (isBlocked(prop)) return undefined;
			const descriptor = Reflect.getOwnPropertyDescriptor(t, prop);
			if (!descriptor) return undefined;
			// Return the scoped value so `descriptor.value` is not the raw,
			// unproxied namespace; otherwise a script could read the original
			// object and reach unguarded keys/db managers directly.
			if ('value' in descriptor) {
				return { ...descriptor, value: readScoped(t, prop) };
			}
			return descriptor;
		},
	});
}

/**
 * Creates a read-only, access-scoped proxy around the Corsair client. It hides
 * unguarded namespaces and every symbol-keyed property (so the internal config
 * behind `Symbol.for('corsair:internal')` is unreachable), and wraps
 * `withTenant` so the tenant client it returns is scoped the same way.
 */
function createScopedCorsairProxy(corsair: unknown): unknown {
	if (!corsair || typeof corsair !== 'object') return corsair;
	return makeScopedProxy(corsair as object, 'top');
}

export function buildCorsairToolDefs(
	options: BaseMcpOptions,
): CorsairToolDef[] {
	const { corsair, runOptions } = options;

	const defs: CorsairToolDef[] = [
		{
			name: 'list_operations',
			description:
				"List available Corsair operations. Without options returns all API endpoints across every plugin. Filter by plugin (e.g. 'slack') and/or type ('api' | 'webhooks' | 'db').",
			shape: {
				plugin: z
					.string()
					.optional()
					.describe("Plugin ID to filter by, e.g. 'slack' or 'github'"),
				type: z
					.enum(['api', 'webhooks', 'db'])
					.optional()
					.describe("Operation type: 'api' (default), 'webhooks', or 'db'"),
			},
			handler: async ({ plugin, type }) => {
				const result = listOperations(corsair as AnyCorsairInstance, {
					plugin: plugin as string | undefined,
					type: type as 'api' | 'webhooks' | 'db' | undefined,
				});
				return {
					content: [{ type: 'text', text: result }],
				};
			},
		},
		{
			name: 'get_schema',
			description:
				"Get the schema and metadata for a Corsair operation path. Accepts API paths ('slack.api.channels.list'), webhook paths ('slack.webhooks.messages.message'), or DB paths ('slack.db.messages.search').",
			shape: {
				path: z
					.string()
					.describe(
						"Full dot-path from list_operations, e.g. 'slack.api.channels.list'",
					),
			},
			handler: async ({ path }) => {
				const result = formatGetSchemaResponse(
					corsair as AnyCorsairInstance,
					path as string,
				);
				return {
					content: [{ type: 'text', text: result }],
				};
			},
		},
		{
			name: 'run_script',
			description:
				'Run a JavaScript script with `corsair` as the only variable in scope. Call Corsair operations, filter or transform the results inline, and return only what you need. The return value becomes the tool output.',
			shape: {
				code: z
					.string()
					.describe(
						'Async JS script with `corsair` in scope. Return the value you want. Example:\nconst result = await corsair.slack.api.channels.list({});\nconst channel = result.channels?.find(c => c.name === "general");\nreturn channel?.id;',
					),
			},
			handler: async ({ code }) => {
				const readonly = runOptions?.readonly || false;
				try {
					const scopedCorsair = createScopedCorsairProxy(corsair);
					const fn = new Function(
						'corsair',
						`return (async () => { ${code} })()`,
					);
					const invoke = () =>
						(fn as (c: unknown) => Promise<unknown>)(scopedCorsair);
					// When readonly is required, run the whole script inside a readonly
					// scope that takes precedence over the developer's permission config.
					// Any write/destructive endpoint throws and aborts the script.
					const result = readonly ? await runReadonly(invoke) : await invoke();
					return formatRunScriptResult(result);
				} catch (err) {
					return formatRunScriptError(err);
				}
			},
		},
	];

	return defs;
}
