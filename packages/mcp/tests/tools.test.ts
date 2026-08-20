import type { CorsairToolDef } from '../src/core/tools';
import { buildCorsairToolDefs } from '../src/core/tools';

type CorsairToolOptions = Parameters<typeof buildCorsairToolDefs>[0];

const INTERNAL_CONFIG_SYMBOL = Symbol.for('corsair:internal');

type MockClient = {
	github: {
		hacked?: unknown;
		api: {
			repositories: {
				list: ((...args: unknown[]) => unknown) & { hacked?: unknown };
			};
		};
		keys: unknown;
	};
	slack: { api: Record<string, unknown>; keys: unknown; db: unknown };
	chats: { create: () => string };
};

function buildRunScriptTool(runOptions: CorsairToolOptions['runOptions']): {
	tool: CorsairToolDef;
	mock: MockClient;
} {
	const list = Object.assign(() => [], {});
	const mock = {
		github: {
			keys: { get_access_token: () => 'github-token' },
			api: { repositories: { list } },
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
		db: { query: () => 'top-db' },
		chats: { create: () => 'chat-created' },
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
): Promise<{ text: string; isError: boolean }> {
	const result = await runScriptTool.handler({ code });
	const first = result.content[0];
	return {
		text: first && 'text' in first ? first.text : '',
		isError: result.isError === true,
	};
}

const readonlyCases: Array<CorsairToolOptions['runOptions']> = [
	{ readonly: true },
	{ readonly: false },
];

describe('run_script tool scoping', () => {
	it.each(readonlyCases)(
		'hides unguarded surfaces when readonly is $readonly',
		async (runOptions) => {
			const { tool } = buildRunScriptTool(runOptions);

			const blocked = [
				'return corsair.keys.get();',
				'return corsair.github.keys.get_access_token();',
				'return corsair.slack.db.messages.upsertByEntityId();',
				'return corsair.manage.listPlugins();',
				'return corsair.workflows.run();',
				'return corsair.permissions.list();',
				'return corsair.database.pool;',
				'return corsair.db.query();',
				'return corsair.chats.create();',
				`return corsair[Symbol.for('corsair:internal')].database;`,
				'return corsair.withTenant("t").slack.keys.get_access_token();',
			];

			for (const code of blocked) {
				const result = await runScript(tool, code);
				expect(result.isError).toBe(true);
				expect(result.text).toMatch(/Cannot read propert(y|ies) of undefined/);
			}

			const hiddenKeys = await runScript(tool, 'return corsair.keys;');
			expect(hiddenKeys.isError).toBe(false);
			expect(hiddenKeys.text).toBe('null');
		},
	);

	it.each(readonlyCases)(
		'keeps allowed api reads working when readonly is $readonly',
		async (runOptions) => {
			const { tool } = buildRunScriptTool(runOptions);

			const tenantInfo = await runScript(
				tool,
				'return corsair.withTenant("t").slack.api.info();',
			);
			expect(tenantInfo.isError).toBe(false);
			expect(tenantInfo.text).toBe('{\n  "id": "info"\n}');

			const repos = await runScript(
				tool,
				'return corsair.github.api.repositories.list();',
			);
			expect(repos.isError).toBe(false);
			expect(repos.text).toBe('[]');
		},
	);

	it.each(readonlyCases)(
		'does not leak blocked surfaces through reflection when readonly is $readonly',
		async (runOptions) => {
			const { tool } = buildRunScriptTool(runOptions);

			const githubDesc = await runScript(
				tool,
				`const d = Object.getOwnPropertyDescriptor(corsair, 'github'); return d && d.value && d.value.keys ? 'EXPOSED' : 'SAFE';`,
			);
			expect(githubDesc.isError).toBe(false);
			expect(githubDesc.text).toBe('"SAFE"');

			const slackDesc = await runScript(
				tool,
				`const d = Object.getOwnPropertyDescriptor(corsair, 'slack'); return d && d.value && d.value.db ? 'EXPOSED' : 'SAFE';`,
			);
			expect(slackDesc.isError).toBe(false);
			expect(slackDesc.text).toBe('"SAFE"');

			const blockedDesc = await runScript(
				tool,
				`return [
					Object.getOwnPropertyDescriptor(corsair, 'keys'),
					Object.getOwnPropertyDescriptor(corsair, 'manage'),
					Object.getOwnPropertyDescriptor(corsair.github, 'keys'),
					Object.getOwnPropertyDescriptor(corsair.slack, 'db'),
					Object.getOwnPropertyDescriptor(corsair, Symbol.for('corsair:internal'))
				];`,
			);
			expect(blockedDesc.isError).toBe(false);
			expect(blockedDesc.text).toBe(
				'[\n  null,\n  null,\n  null,\n  null,\n  null\n]',
			);

			const ownKeys = await runScript(
				tool,
				'return [...Object.keys(corsair), ...Object.getOwnPropertySymbols(corsair).map(String)];',
			);
			expect(ownKeys.isError).toBe(false);
			expect(ownKeys.text).not.toMatch(
				/keys|manage|workflows|permissions|database|chats|corsair:internal/,
			);

			const inOperator = await runScript(
				tool,
				`return ['keys' in corsair, 'manage' in corsair, 'chats' in corsair];`,
			);
			expect(inOperator.isError).toBe(false);
			expect(inOperator.text).toBe('[\n  false,\n  false,\n  false\n]');
		},
	);

	it.each(readonlyCases)(
		'does not dump internals via util.inspect when readonly is $readonly',
		async (runOptions) => {
			const { tool } = buildRunScriptTool(runOptions);
			const result = await runScript(
				tool,
				`const { inspect } = process.getBuiltinModule('node:util'); return inspect(corsair, { depth: 8, showHidden: true, showProxy: true });`,
			);
			expect(result.isError).toBe(false);
			expect(result.text).not.toMatch(/internal-kek/);
			expect(result.text).not.toMatch(/root-secret/);
			expect(result.text).not.toMatch(/github-token/);
			expect(result.text).not.toMatch(/Symbol\(corsair:internal\)/);
		},
	);

	it.each(readonlyCases)(
		'does not mutate the live client when readonly is $readonly',
		async (runOptions) => {
			const { tool, mock } = buildRunScriptTool(runOptions);

			const assign = await runScript(
				tool,
				'corsair.github = { hacked: 1 }; return "assigned";',
			);
			expect(assign.isError).toBe(true);
			expect(mock.github.hacked).toBeUndefined();

			const nested = await runScript(
				tool,
				'corsair.slack.api = { hacked: 1 }; return "assigned";',
			);
			expect(nested.isError).toBe(true);
			expect(mock.slack.api.hacked).toBeUndefined();

			const deleted = await runScript(
				tool,
				'delete corsair.github; return "deleted";',
			);
			expect(deleted.isError).toBe(true);
			expect(mock.github.api.repositories.list).toEqual(expect.any(Function));

			const defined = await runScript(
				tool,
				'Object.defineProperty(corsair, "stolen", { value: 1 }); return "defined";',
			);
			expect(defined.isError).toBe(true);
			expect(Object.prototype.hasOwnProperty.call(mock, 'stolen')).toBe(false);

			const proto = await runScript(
				tool,
				'Object.setPrototypeOf(corsair, { leaked: true }); return "proto";',
			);
			expect(proto.isError).toBe(true);
			expect(
				(Object.getPrototypeOf(mock) as { leaked?: boolean }).leaked,
			).toBeUndefined();

			expect(Object.isExtensible(mock)).toBe(true);
			const extensions = await runScript(
				tool,
				'Object.preventExtensions(corsair); return Object.isExtensible(corsair);',
			);
			expect(extensions.isError).toBe(false);
			expect(extensions.text).toBe('false');
			expect(Object.isExtensible(mock)).toBe(true);

			const fnStamp = await runScript(
				tool,
				'corsair.github.api.repositories.list.hacked = 1; return "stamped";',
			);
			expect(fnStamp.isError).toBe(false);
			expect(mock.github.api.repositories.list.hacked).toBeUndefined();
		},
	);
});
