// Undefined names in our own scripts (liveness refresh, 2026-12-08).
//
// `node --test` and `node file.ts` only strip types, so a name that resolves to nothing is found
// when, and only if, the line runs. `test/agentic/runner/runner.ts check` referenced a variable a
// refactor had renamed, after printing its verdict and before its teardown, and nothing noticed
// for four weeks: the runner is local-only, and nothing else executes that line. Upstream's
// typecheck covers the patched upstream tree, not this repository's scripts.
//
// This runs TypeScript over every tracked script (ts, mts, cts, js, mjs, cjs), each file its own
// module, and fails on exactly the diagnostics that are a ReferenceError at runtime: a name that
// resolves to nothing, a shorthand property with no binding, a binding used before its
// declaration. Type errors are not reported: these scripts are loosely typed on purpose, and a
// gate that fails on everything gets switched off. The compiler is upstream's own, pinned by the
// pinned tree's lockfile and installed with its registry signatures checked (patch-build), so
// nothing new is fetched.
//
// Every run proves itself first: a source with each defect must be reported, by the same
// program options, and a clean one must not. A checker that reports nothing on the injected
// defect fails the run, so a broken compiler load or option set cannot pass as "no problems".
//
//   node build/check-names.ts <pinned upstream tree with node_modules>

import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import * as fs from 'node:fs';
import * as path from 'node:path';

const repo = path.resolve(import.meta.dirname, '..');

/** The diagnostics that are a ReferenceError at runtime, and nothing else. */
export const REFERENCE_ERRORS: ReadonlyMap<number, string> = new Map([
	[2304, 'cannot find name'],
	[2552, 'cannot find name (did you mean)'],
	[2580, 'cannot find name (needs node types)'],
	[2581, 'cannot find name (needs jquery types)'],
	[2582, 'cannot find name (needs test types)'],
	[2583, 'cannot find name (needs a newer lib)'],
	[2584, 'cannot find name (needs the dom lib)'],
	[2591, 'cannot find name (needs node types)'],
	[2592, 'cannot find name (needs jquery types)'],
	[2593, 'cannot find name (needs test types)'],
	[2662, 'cannot find name (did you mean the static member)'],
	[2663, 'cannot find name (did you mean the instance member)'],
	[18004, 'no value in scope for the shorthand property'],
	[2448, 'block-scoped variable used before its declaration'],
	[2450, 'enum used before its declaration'],
	[2449, 'class used before its declaration'],
	// Further shapes that throw a ReferenceError at runtime (review round LNR, LNR-1).
	[2373, 'parameter used before its declaration in another parameter default'],
	[2693, 'a type used as a value (nothing exists at runtime once types are stripped)'],
	[1361, 'a type-only import used as a value (the import is stripped)'],
	[2686, 'a UMD global used from a module'],
	[17009, '`this` before `super()`'],
	[17011, '`super` property before `super()`'],
	[2377, 'a derived constructor that never calls `super()`'],
]);

/** Directives that would hide a diagnostic. They are neutralised before checking, same length so positions hold. */
const SUPPRESSION = /@ts-(nocheck|ignore|expect-error)/g;
const neutralise = (text: string) => text.replace(SUPPRESSION, m => m.replace('@ts-', '@ts_'));

const SCRIPT = /\.(ts|mts|cts|tsx|js|mjs|cjs|jsx)$/;
const DECLARATION = /\.d\.[mc]?ts$/;

type Ts = typeof import('typescript');

function loadTs(tree: string): Ts {
	const pkg = path.join(tree, 'node_modules', 'typescript', 'package.json');
	if (!fs.existsSync(pkg)) {
		throw new Error(`no TypeScript in ${tree}/node_modules (install the pinned tree's dependencies first)`);
	}
	return createRequire(pkg)('typescript') as Ts;
}

function options(ts: Ts, tree: string): import('typescript').CompilerOptions {
	return {
		noEmit: true,
		allowJs: true,
		checkJs: true,
		// Every file its own scope: a top-level name in one script never satisfies another.
		moduleDetection: ts.ModuleDetectionKind.Force,
		target: ts.ScriptTarget.ESNext,
		module: ts.ModuleKind.NodeNext,
		moduleResolution: ts.ModuleResolutionKind.NodeNext,
		allowImportingTsExtensions: true,
		// Node for the scripts, the DOM for browser-side fixtures and page code.
		lib: ['lib.esnext.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
		types: ['node'],
		typeRoots: [path.join(tree, 'node_modules', '\u0040types')],
		skipLibCheck: true,
		experimentalDecorators: true,
	};
}

export interface NameProblem { readonly file: string; readonly line: number; readonly code: number; readonly message: string }

/**
 * The codes a name that is never evaluated can raise: "cannot find name", and a type or type-only
 * import used as a value (a bare `typeof` of either yields "undefined"). Temporal-dead-zone codes are
 * not here, because `typeof` of a binding in its dead zone throws.
 */
const RESOLUTION = new Set([2304, 2552, 2580, 2581, 2582, 2583, 2584, 2591, 2592, 2593, 2662, 2663, 2693, 1361]);

/**
 * Whether the name a resolution diagnostic points at is never evaluated, so can't throw (PR review
 * on #89): a type position (erased), `implements` or an interface's `extends`, a bare `typeof x`
 * (which yields "undefined"), or a JSDoc type in a comment. Anything else is reported: when the
 * diagnostic can't be placed, it counts as code that runs.
 */
export function notEvaluated(ts: Ts, sf: import('typescript').SourceFile, pos: number): boolean {
	let found: import('typescript').Node | undefined;
	let deepest: import('typescript').Node = sf;
	const visit = (n: import('typescript').Node): void => {
		if (found || pos < n.pos || pos >= n.end) {
			return;
		}
		deepest = n;
		if (ts.isIdentifier(n) && n.getStart(sf) === pos) {
			found = n;
			return;
		}
		ts.forEachChild(n, visit);
	};
	ts.forEachChild(sf, visit);
	if (!found) {
		// In a node's leading trivia: a comment, so a JSDoc type, which nothing evaluates.
		return pos < (deepest as import('typescript').Node).getStart(sf);
	}
	const id = found as import('typescript').Identifier;
	let operand: import('typescript').Node = id;
	// `typeof (x)`, `typeof (x as T)`, `typeof x!`, `typeof (x satisfies T)` and `typeof <T>x` are
	// still a bare typeof once types are stripped (review on #89).
	const erased = (n: import('typescript').Node): boolean => ts.isParenthesizedExpression(n) || ts.isAsExpression(n)
		|| ts.isNonNullExpression(n) || ts.isSatisfiesExpression(n) || ts.isTypeAssertionExpression(n);
	while (erased(operand.parent) && (operand.parent as import('typescript').ParenthesizedExpression).expression === operand) {
		operand = operand.parent;
	}
	if (ts.isTypeOfExpression(operand.parent) && operand.parent.expression === operand) {
		return true;
	}
	for (let n: import('typescript').Node | undefined = id.parent; n && n !== sf; n = n.parent) {
		if (ts.isHeritageClause(n)) {
			return n.token === ts.SyntaxKind.ImplementsKeyword || ts.isInterfaceDeclaration(n.parent);
		}
		if (ts.isExpressionWithTypeArguments(n)) {
			continue; // decided by its heritage clause: `extends` on a class runs
		}
		if (ts.isTypeNode(n) || ts.isTypeAliasDeclaration(n) || ts.isInterfaceDeclaration(n)) {
			return true;
		}
	}
	return false;
}

/** The ReferenceError diagnostics for `files`; `host` lets the self-test supply sources in memory. */
export function nameProblems(ts: Ts, tree: string, files: readonly string[], sources?: ReadonlyMap<string, string>): NameProblem[] {
	const opts = options(ts, tree);
	const host = ts.createCompilerHost(opts, true);
	// Every root file is read through `neutralise`, so `@ts-nocheck`, `@ts-ignore` and
	// `@ts-expect-error` cannot hide a name that would throw (LNR-1). Lib files are left alone.
	const roots = new Set(files);
	const text = (f: string): string | undefined => sources?.get(f) ?? host.readFile(f);
	const getSource = host.getSourceFile.bind(host);
	const exists = host.fileExists.bind(host);
	host.fileExists = f => (sources?.has(f) ?? false) || exists(f);
	host.getSourceFile = (f, lang, ...rest) => {
		if (!roots.has(f)) {
			return getSource(f, lang, ...rest);
		}
		const t = text(f);
		return t === undefined ? undefined : ts.createSourceFile(f, neutralise(t), lang, true);
	};
	const program = ts.createProgram({ rootNames: [...files], options: opts, host });
	// A lib or types entry that failed to load would make every global "missing" or, worse, make
	// nothing checkable; either way the run is not evidence.
	const global = program.getOptionsDiagnostics().concat(program.getGlobalDiagnostics());
	if (global.length) {
		throw new Error(`the checker's own configuration failed: ${global.map(d => ts.flattenDiagnosticMessageText(d.messageText, ' ')).join('; ')}`);
	}
	const out: NameProblem[] = [];
	for (const f of files) {
		const sf = program.getSourceFile(f);
		if (!sf) {
			throw new Error(`${f} was not loaded`);
		}
		for (const d of program.getSyntacticDiagnostics(sf).concat(program.getSemanticDiagnostics(sf))) {
			if (!REFERENCE_ERRORS.has(d.code) || (d.start !== undefined && RESOLUTION.has(d.code) && notEvaluated(ts, sf, d.start))) {
				continue;
			}
			const line = d.start === undefined ? 0 : sf.getLineAndCharacterOfPosition(d.start).line + 1;
			out.push({ file: path.relative(repo, f), line, code: d.code, message: ts.flattenDiagnosticMessageText(d.messageText, ' ') });
		}
	}
	return out;
}

/**
 * Injects each defect, every one of which must be reported, and a clean file that must not be. The
 * cases live inside this function, so the findings register can cite one as a regression test.
 */
export function selfTest(ts: Ts, tree: string): { problems: string[]; injected: number } {
	const SELF_TEST: ReadonlyArray<{ name: string; source: string; code?: number }> = [
		// The defect that went unnoticed: a renamed binding still named in an object shorthand.
		{ name: 'shorthand.ts', source: 'const leaked = [1];\nconsole.log(JSON.stringify({ leakedCanaries }));\nconsole.log(leaked);\n', code: 18004 },
		{ name: 'plain.ts', source: 'export const n = undefinedThing + 1;\n', code: 2304 },
		{ name: 'typo.mjs', source: 'const value = 1;\nconsole.log(valeu);\n', code: 2552 },
		{ name: 'tdz.ts', source: 'console.log(later);\nconst later = 1;\n', code: 2448 },
		{ name: 'cjs.cjs', source: 'module.exports = missingHelper();\n', code: 2304 },
		{ name: 'param-tdz.ts', source: 'function f(a = b, b = 1) { return a + b; }\nf();\n', code: 2373 },
		{ name: 'type-as-value.ts', source: 'interface V { n: number }\nconsole.log(V);\n', code: 2693 },
		{ name: 'this-before-super.ts', source: 'class A {}\nclass B extends A { n: number; constructor() { this.n = 1; super(); } }\nnew B();\n', code: 17009 },
		// A suppression directive must not hide a name that would throw.
		{ name: 'ignored.ts', source: '// @ts-ignore\nconsole.log(hiddenName);\n', code: 2304 },
		{ name: 'nocheck.js', source: '// @ts-nocheck\nconsole.log(hiddenToo);\n', code: 2304 },
		{ name: 'clean.ts', source: 'import * as fs from "node:fs";\nconst a = { fs, n: process.pid };\nconsole.log(a, document.title, structuredClone(a));\n' },
		// Never evaluated, so not reported (PR review on #89): type positions, `implements`, a
		// bare `typeof`, and a JSDoc type.
		{ name: 'clean-types.ts', source: 'type Alias = MissingType;\nlet v: AlsoMissing | undefined;\nclass C implements NotThere {}\ninterface I extends NotEither {}\nconsole.log(typeof missingGlobal, typeof (missingParen), typeof ((missingTwice)), v, new C(), {} as I as Alias);\n' },
		{ name: 'clean-typeof-erased.ts', source: 'import type { Stats } from "node:fs";\ninterface Shape { n: number }\nconsole.log(typeof Shape, typeof Stats, typeof (missingAs as unknown), typeof missingBang!, typeof (missingBang2!), typeof (missingSat satisfies unknown), typeof (<unknown>missingCast));\n' },
		{ name: 'clean-jsdoc.js', source: '/** @type {MissingDocType} */\nconst x = 1;\nconsole.log(x);\n' },
		// ...but these are, because they run.
		{ name: 'class-extends.ts', source: 'class D extends MissingBase {}\nnew D();\n', code: 2304 },
		{ name: 'typeof-member.ts', source: 'console.log(typeof missingRoot.member);\n', code: 2304 },
		{ name: 'typeof-paren-member.ts', source: 'console.log(typeof (missingRootP.member));\n', code: 2304 },
		{ name: 'typeof-tdz.ts', source: 'console.log(typeof laterBound);\nlet laterBound = 1;\nconsole.log(laterBound);\n', code: 2448 },
		{ name: 'type-only-value.ts', source: 'import type { Stats } from "node:fs";\nconsole.log(Stats);\n', code: 1361 },
	];
	const dir = path.join(repo, '.work', 'check-names-self-test');
	const sources = new Map(SELF_TEST.map(t => [path.join(dir, t.name), t.source]));
	const got = nameProblems(ts, tree, [...sources.keys()], sources);
	const problems: string[] = [];
	for (const t of SELF_TEST) {
		const mine = got.filter(p => path.basename(p.file) === t.name);
		if (t.code === undefined && mine.length) {
			problems.push(`self-test: the clean file was reported: ${mine.map(p => `${p.code} ${p.message}`).join('; ')}`);
		} else if (t.code !== undefined && !mine.some(p => p.code === t.code)) {
			problems.push(`self-test: ${t.name} was not reported as ${t.code} (${REFERENCE_ERRORS.get(t.code)}); got ${mine.map(p => p.code).join(', ') || 'nothing'}`);
		}
	}
	return { problems, injected: SELF_TEST.filter(t => t.code !== undefined).length };
}

/** Every tracked script in this repository: from `git ls-files`, or from `listFile` (NUL-separated, as `git ls-files -z` writes it; `-` for stdin) where git can't see the repository, as in a container over a linked worktree. */
export function trackedScripts(listFile?: string): string[] {
	const listed = listFile === '-' ? fs.readFileSync(0, 'utf8') : listFile ? fs.readFileSync(listFile, 'utf8') : execFileSync('git', ['-C', repo, 'ls-files', '-z'], { encoding: 'utf8' });
	const files = listed.split('\0').filter(Boolean);
	if (!files.length) {
		throw new Error('no tracked files listed, so there is nothing to check');
	}
	const scripts = files.filter(f => SCRIPT.test(f) && !DECLARATION.test(f)).map(f => path.join(repo, f));
	// A listing with no scripts in it would check nothing and pass (LNR-2).
	if (!scripts.length) {
		throw new Error('the listing holds no scripts, so there is nothing to check');
	}
	return scripts;
}

if (import.meta.main) {
	const args = process.argv.slice(2);
	const at = args.indexOf('--files');
	const listFile = at >= 0 ? args.splice(at, 2)[1] : undefined;
	const tree = args[0];
	if (!tree || (at >= 0 && !listFile)) {
		console.error('usage: node build/check-names.ts <pinned upstream tree with node_modules> [--files <git ls-files -z output>]');
		process.exit(2);
	}
	const ts = loadTs(path.resolve(tree));
	const self = selfTest(ts, path.resolve(tree));
	if (self.problems.length) {
		console.error(self.problems.join('\n'));
		console.error('check-names: the self-test failed, so a clean result below would not be evidence');
		process.exit(1);
	}
	console.log(`check-names self-test: ok (${self.injected} injected defects reported, the clean files not)`);
	const files = trackedScripts(listFile);
	const problems = nameProblems(ts, path.resolve(tree), files);
	for (const p of problems) {
		console.error(`${p.file}:${p.line}: TS${p.code} ${p.message}`);
	}
	if (problems.length) {
		console.error(`check-names: ${problems.length} name(s) that would throw a ReferenceError at runtime`);
		process.exit(1);
	}
	console.log(`check-names: ok (${files.length} scripts, TypeScript ${ts.version})`);
}
