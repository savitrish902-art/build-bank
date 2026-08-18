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
 * Top-level namespaces that must not be visible to a run_script script.
 * They expose raw credentials (keys), raw database access (db), management
 * and tenant control (manage), permission transitions (permissions), and
 * workflow execution (workflows). The `api.*` surface stays reachable because
 * endpoint binding already enforces readonly mode and permission policy before
 * an endpoint runs.
 */
const BLOCKED_TOP_LEVEL_NAMESPACES = new Set<string>([
	'manage',
	'keys',
	'permissions',
	'workflows',
	'database',
]);

/**
 * Creates a proxy around the Corsair client that hides unguarded namespaces.
 *
 * It blocks:
 *  - top-level `manage`, `keys`, `permissions`, `workflows` and `database`
 *  - plugin-level `keys` and `db`
 *  - every symbol-keyed property, so a script cannot read the internal config
 *    via the globally reconstructible `Symbol.for('corsair:internal')`, which
 *    would expose the runtime database, KEK, plugins, permissions and hub config
 *
 * `withTenant` is wrapped so the tenant client it returns is also proxied.
 */
function createScopedCorsairProxy(corsair: unknown): unknown {
	if (!corsair || typeof corsair !== 'object') return corsair;

	// Runtime reflection helper for accessing a dynamic property on the client.
	const getRaw = (target: object, prop: PropertyKey): unknown =>
		(target as ScopedCorsair)[prop];

	const isBlockedTopLevel = (prop: PropertyKey): boolean =>
		typeof prop === 'symbol' ||
		BLOCKED_TOP_LEVEL_NAMESPACES.has(String(prop));

	const isBlockedAtPluginLevel = (prop: PropertyKey): boolean =>
		typeof prop === 'symbol' || prop === 'keys' || prop === 'db';

	// Every top-level object namespace is a plugin. Proxy it so a script can
	// never reach the unguarded `.keys` or `.db` members on it.
	const proxyPluginNamespace = (plugin: unknown): unknown =>
		new Proxy(plugin as object, {
			get(pluginTarget, pluginProp) {
				if (isBlockedAtPluginLevel(pluginProp)) return undefined;
				return getRaw(pluginTarget, pluginProp);
			},
			ownKeys(pluginTarget) {
				return Reflect.ownKeys(pluginTarget).filter(
					(k) => !isBlockedAtPluginLevel(k),
				);
			},
			getOwnPropertyDescriptor(pluginTarget, pluginProp) {
				if (isBlockedAtPluginLevel(pluginProp)) return undefined;
				return Reflect.getOwnPropertyDescriptor(pluginTarget, pluginProp);
			},
		});

	return new Proxy(corsair as object, {
		get(target, prop) {
			if (isBlockedTopLevel(prop)) return undefined;

			// Wrap withTenant so a tenant client is scoped the same way.
			if (prop === 'withTenant') {
				const original = getRaw(target, prop);
				if (typeof original === 'function') {
					return (tenantId: string) =>
						createScopedCorsairProxy(
							original.call(target as ScopedCorsair, tenantId),
						);
				}
			}

			const value = getRaw(target, prop);

			// Top-level object namespaces are plugins; scope those too.
			if (
				typeof prop === 'string' &&
				value &&
				typeof value === 'object' &&
				!Array.isArray(value)
			) {
				return proxyPluginNamespace(value);
			}

			return value;
		},
		ownKeys(target) {
			return Reflect.ownKeys(target).filter((k) => !isBlockedTopLevel(k));
		},
		getOwnPropertyDescriptor(target, prop) {
			if (isBlockedTopLevel(prop)) return undefined;
			return Reflect.getOwnPropertyDescriptor(target, prop);
		},
	});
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
