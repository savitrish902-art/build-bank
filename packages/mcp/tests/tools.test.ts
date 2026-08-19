import type { CorsairToolDef } from '../src/core/tools';
import { buildCorsairToolDefs } from '../src/core/tools';

type CorsairToolOptions = Parameters<typeof buildCorsairToolDefs>[0];

/**
 * The Corsair client stores its runtime internals under this globally
 * reconstructible symbol. A run_script proof-of-leak must not be able to read it.
 */
const INTERNAL_CONFIG_SYMBOL = Symbol.for('corsair:internal');

/**
 * Minimal shape of the mock client calls, used to assert that run_script
 * writes never land on the live object. Only the fields the tests probe are
 * declared; everything else flows through type casts that stay at compile time.
 */
type MockClient = {
	github: Record<string, unknown>;
	slack: { api: Record<string, unknown>; keys: unknown; db: unknown };
};

/**
 * Builds a run_script tool around a mock Corsair client with the common
 * unguarded namespaces (keys, db, manage, workflows, permissions, symbols)
 * plus the allowed api.* surface and a withTenant entry point. The mock is
 * returned alongside the tool so tests can assert the live client is never
 * mutated.
 */
function buildRunScriptTool(runOptions: CorsairToolOptions['runOptions']): {
	tool: CorsairToolDef;
	mock: unknown;
} {
	const mock: unknown = {
		github: {
			keys: { get_access_token: () => 'github-token' },
			api: { repositories: { list: () => [] } },
		},
		slack: {
			keys: { get_refresh_token: () => 'slack-token' },
			db: { messages: { upsertByEntityId: () => 'upserted' } },
			api: { info: () => ({ id: 'info' }) },
		},
		linear: { api: { issues: { list: () => [] } } },
		manage: { listPlugins: () => [] },
		workflows: { run: () => 'ran' },
		permissions: { list: () => [] },
		keys: { get: () => 'root-secret' },
		database: { pool: 'raw-pool' },
		withTenant: (tenantId: string) => ({
			tenant: tenantId,
			slack: {
				keys: { get_access_token: () => `${tenantId}-token` },
				api: { info: () => ({ id: 'info' }) },
			},
			github: { db: { issues: { update: () => 'changed' } } },
		}),
		[INTERNAL_CONFIG_SYMBOL]: { database: 'internal', kek: 'internal-kek' },
	};

	const tools = buildCorsairToolDefs({
		corsair: mock as unknown as CorsairToolOptions['corsair'],
		runOptions,
	});

	const tool = tools.find((t) => t.name === 'run_script')!;
	return { tool, mock };
}

async function runScript(
	runScriptTool: CorsairToolDef,
	code: string,
): Promise<string> {
	const result = await runScriptTool.handler({ code });
	// A tool result can be text, image, audio, or a resource. Errors surface as
	// text, so read the text variant when present and ignore the others.
	const first = result.content[0];
	return first && 'text' in first ? first.text : '';
}

describe('run_script tool scoping', () => {
	it('blocks unguarded surfaces regardless of the permission mode', async () => {
		const modeCases: Array<CorsairToolOptions['runOptions']> = [
			{ readonly: true },
			{ readonly: false },
		];

		for (const runOptions of modeCases) {
			const { tool, mock } = buildRunScriptTool(runOptions);

			// root keys namespace
			await expect(
				runScript(tool, 'return corsair.keys.get();'),
			).resolves.toMatch(/TypeError/);

			// plugin keys namespace
			await expect(
				runScript(tool, 'return corsair.github.keys.get_access_token();'),
			).resolves.toMatch(/TypeError/);

			// plugin db namespace
			await expect(
				runScript(tool, 'return corsair.slack.db.messages.upsertByEntityId();'),
			).resolves.toMatch(/TypeError/);

			// manage namespace
			await expect(
				runScript(tool, 'return corsair.manage.listPlugins();'),
			).resolves.toMatch(/TypeError/);

			// workflows namespace (can execute code server-side)
			await expect(
				runScript(tool, 'return corsair.workflows.run();'),
			).resolves.toMatch(/TypeError/);

			// permissions namespace
			await expect(
				runScript(tool, 'return corsair.permissions.list();'),
			).resolves.toMatch(/TypeError/);

			// plausible but unguarded database surface
			await expect(
				runScript(tool, 'return corsair.database.pool;'),
			).resolves.toMatch(/TypeError/);

			// internal config symbol must not be readable (Greptile P1)
			await expect(
				runScript(
					tool,
					`return corsair[Symbol.for('corsair:internal')].database;`,
				),
			).resolves.toMatch(/TypeError/);

			// reflective descriptor access must return the scoped namespace too
			// (Greptile P1): `descriptor.value` must not be the raw keys/db client
			await expect(
				runScript(
					tool,
					`const d = Object.getOwnPropertyDescriptor(corsair, 'github'); return d && d.value && d.value.keys ? 'EXPOSED' : 'SAFE';`,
				),
			).resolves.toBe('"SAFE"');

			await expect(
				runScript(
					tool,
					`const d = Object.getOwnPropertyDescriptor(corsair, 'slack'); return d && d.value && d.value.db ? 'EXPOSED' : 'SAFE';`,
				),
			).resolves.toBe('"SAFE"');

			// tenant-scoped client is also scoped: keys/db stay blocked
			await expect(
				runScript(
					tool,
					'return corsair.withTenant("t").slack.keys.get_access_token();',
				),
			).resolves.toMatch(/TypeError/);

			// ...but a tenant-scoped API read is preserved
			await expect(
				runScript(tool, 'return corsair.withTenant("t").slack.api.info();'),
			).resolves.not.toMatch(/TypeError/);

			// the allowed api.* surface keeps working
			await expect(
				runScript(tool, 'return corsair.github.api.repositories.list();'),
			).resolves.not.toMatch(/TypeError/);

			// writes must not mutate the live client (read-only scope)
			await expect(
				runScript(
					tool,
					'corsair.github = { hacked: 1 }; return Object.keys(corsair.github).join(",");',
				),
			).resolves.toBe('"api"');
			expect((mock as MockClient).github.hacked).toBeUndefined();

			// ...including writes to nested namespaces
			await expect(
				runScript(
					tool,
					'corsair.slack.api = { hacked: 1 }; return Object.keys(corsair.slack.api).join(",");',
				),
			).resolves.toBe('"info"');
			expect((mock as MockClient).slack.api.hacked).toBeUndefined();
		}
	});
});
