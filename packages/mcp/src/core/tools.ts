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

type ScopeDepth = 'top' | 'plugin' | 'deep';

const BLOCKED_AT_TOP = new Set([
	'manage',
	'keys',
	'permissions',
	'workflows',
	'database',
	'db',
	'chats',
]);

const BLOCKED_AT_PLUGIN = new Set(['keys', 'db']);

function blockedNames(depth: ScopeDepth): ReadonlySet<string> {
	if (depth === 'top') return BLOCKED_AT_TOP;
	if (depth === 'plugin') return BLOCKED_AT_PLUGIN;
	return new Set();
}

function nextScopeDepth(depth: ScopeDepth): ScopeDepth {
	return depth === 'top' ? 'plugin' : 'deep';
}

function wrapFunction(
	fn: (...args: never[]) => unknown,
	thisArg: object,
): (...args: unknown[]) => unknown {
	return (...args: unknown[]) => Reflect.apply(fn, thisArg, args);
}

function createScopedCorsairClient(
	value: unknown,
	depth: ScopeDepth = 'top',
	seen = new WeakMap<object, unknown>(),
): unknown {
	if (
		value === null ||
		(typeof value !== 'object' && typeof value !== 'function')
	) {
		return value;
	}

	const source = value as object;
	const cached = seen.get(source);
	if (cached) return cached;

	if (typeof value === 'function') {
		const wrapped = wrapFunction(
			value as (...args: never[]) => unknown,
			source,
		);
		seen.set(source, wrapped);
		return wrapped;
	}

	if (Array.isArray(value)) {
		const copy: unknown[] = [];
		seen.set(source, copy);
		for (const item of value) {
			copy.push(createScopedCorsairClient(item, nextScopeDepth(depth), seen));
		}
		return Object.freeze(copy);
	}

	const blocked = blockedNames(depth);
	const childDepth = nextScopeDepth(depth);
	const facade: Record<string, unknown> = {};
	seen.set(source, facade);

	for (const key of Object.keys(source)) {
		if (blocked.has(key)) continue;

		const child = (source as Record<string, unknown>)[key];

		if (key === 'withTenant' && typeof child === 'function') {
			facade[key] = (tenantId: string) =>
				createScopedCorsairClient(
					Reflect.apply(child as (id: string) => unknown, source, [tenantId]),
					'top',
				);
			continue;
		}

		if (typeof child === 'function') {
			facade[key] = wrapFunction(
				child as (...args: never[]) => unknown,
				facade,
			);
			continue;
		}

		facade[key] = createScopedCorsairClient(child, childDepth, seen);
	}

	return Object.freeze(facade);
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
					const scopedCorsair = createScopedCorsairClient(corsair);
					const fn = new Function(
						'corsair',
						`"use strict"; return (async () => { ${code} })()`,
					);
					const invoke = () =>
						(fn as (c: unknown) => Promise<unknown>)(scopedCorsair);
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
