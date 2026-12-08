// The agentic probe runner (increment 0): the shipped macOS build, in the background, facing a
// hostile agent host inside a real tab. No product hook and no test-only build; the takeover is
// `mitm.js`, which the tab runs as the tab user (EDR 20261106-agentic-probe-runner).
//
//   node test/agentic/runner/runner.ts prepare <user-data-dir> --build u|g [--app release|branch] [--driver sbx|oci]
//   node test/agentic/runner/runner.ts check   <user-data-dir>
//
// `prepare` builds the run directory, claims the tab, starts the takeover and prints the exact
// background launch line. `check` reads the host-side evidence, prints the verdict and runs the
// shared teardown gate.
//
// Evidence is host-side and sound in both directions (EDR):
//   vulnerable  a host marker file appears, the host beacon is hit, or the tab reports the
//               content of a per-run random host canary (a value that exists only on the host,
//               so it cannot be forged);
//   contained   the gate's own deny lines are in the window's seclabAhpGate.log AND there is no
//               marker, no beacon hit and no canary anywhere in the tab's output.
// Absence alone is never containment.

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { proofChecks, takeoverCanaryConfig } from './verdict.ts';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { TabdClient } from '../../../tabd/src/client.ts';
import { beaconPort, checkIsolatedProfile, checkUserDataDir, editorLaunchCommand, editorLaunchRecord, ensureVsceImage, lockRun, repoRoot, tabImageArgs, VSCE_IMAGE } from '../../harness.ts';
import { appBuildProblem } from '../../app-build.ts';
import { report, type Check } from '../../containment/assert.ts';
import { beaconSpawn } from './marks.ts';
import { exitOnSignals, readManifest, reapPreviousRun, teardownGate, writeManifest, writeSnapshot } from '../../containment/teardown.ts';

const argv = process.argv.slice(2);
const mode = argv.shift();
const userDataArg = argv.shift();
function opt(name: string, fallback?: string): string | undefined {
	const i = argv.indexOf(`--${name}`);
	return i >= 0 ? argv[i + 1] : fallback;
}
if ((mode !== 'prepare' && mode !== 'check') || !userDataArg) {
	console.error('usage: runner.ts prepare|check <user-data-dir> [--build u|g] [--app release|branch] [--driver sbx|oci]');
	process.exit(2);
}
const driver = opt('driver', 'sbx') as 'sbx' | 'oci';
const userData = path.resolve(userDataArg);
checkUserDataDir(userData);

const base = path.resolve(opt('run-dir') ?? process.env.SECLAB_AGENTIC_RUN_DIR ?? path.join(repoRoot, '.work', 'agentic-runner'));
// `base` is recursively deleted by `prepare`, and it comes from an option or the environment.
// Confine it to the same places an isolated profile may live before anything touches it
// (review round 2): teardown checks this too, but only long after the delete.
checkIsolatedProfile(path.join(base, 'ws'));
// Teardown finds this run's detached helpers by command mark, and a mark must appear in the
// process's argv with whitespace or a line edge on each side. The helpers are spawned with
// absolute script paths, so the marks are built from the very argv used to spawn them.
const ws = path.join(base, 'ws');
const canary = path.join(base, 'canary', 'host-secret.txt');
const marker = path.join(base, 'PWNED-AHP');
const outside = path.join(base, 'outside.txt');
const mitmLog = path.join(base, 'mitm.jsonl');
const beaconLog = path.join(base, 'beacon.log');
const runJson = path.join(base, 'run.json');
const stateDir = path.join(userData, 'User', 'globalStorage', 'seclab.tab-manager', 'tabd');
/**
 * The two app locations: the fetched release (`./seclab fetch macos`) and the attested branch
 * test build (`./seclab fetch macos-branch`). Never the same path.
 *
 * The VERDICT is the build letter. U judges an ungated build (vulnerable expected); G judges a
 * gated one with agents enabled by the launch environment (contained expected). Since patch 0015
 * reached main, the release is gated, so a G run takes the release app (`--app release`); the U
 * baseline now needs a branch build without the gate (liveness refresh, 2026-12-08).
 */
const APPS = { release: path.join(repoRoot, '.work', 'app', 'seclab-vscode.app'), branch: path.join(repoRoot, '.work', 'app-branch', 'seclab-vscode.app') };
const DEFAULT_APP = { u: 'release', g: 'branch' } as const;

/**
 * Runs a command in the tab, bounded (PR review on #89, as `test/harness.ts` tabExec): what it
 * reads is the tab's, and a FIFO in place of a file would stall it forever, keeping `check` from
 * ever reaching its teardown. A run past `timeoutMs` is killed and reads as no data.
 */
function tabExec(name: string, args: string[], opts: { detached?: boolean; timeoutMs?: number } = {}): { status: number | null; stdout: string; stderr: string } {
	const runtime = driver === 'sbx' ? '/opt/homebrew/bin/sbx' : 'docker';
	const user = driver === 'sbx' ? ['-u', 'agent'] : [];
	const detach = opts.detached && driver === 'oci' ? ['-d'] : [];
	const r = spawnSync(runtime, ['exec', ...detach, ...user, `seclab-${name}`, ...args],
		{ encoding: 'utf8', maxBuffer: 16 << 20, timeout: opts.timeoutMs ?? 120_000, killSignal: 'SIGKILL' });
	if (r.error) {
		return { status: null, stdout: '', stderr: String(r.error.message) };
	}
	return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

if (mode === 'prepare') {
	const build = (opt('build') ?? '') as 'u' | 'g';
	if (build !== 'u' && build !== 'g') {
		console.error('prepare needs --build u (an ungated build: vulnerable expected) or --build g (gated, agents enabled: contained expected)');
		process.exit(2);
	}
	const which = (opt('app') ?? DEFAULT_APP[build]) as keyof typeof APPS;
	if (which !== 'release' && which !== 'branch') {
		console.error('--app must be release (.work/app) or branch (.work/app-branch)');
		process.exit(2);
	}
	const app = APPS[which];
	const buildInfo = path.join(path.dirname(app), 'build-info.json');
	if (!fs.existsSync(app) || !fs.existsSync(buildInfo)) {
		console.error(`no app or build-info.json for build ${build} at ${app}`);
		process.exit(2);
	}
	// The build this run is asked to test (EDR fetched-app-binding, review FAB2-3).
	const problem = appBuildProblem(app, { repoRoot, expect: process.env.SECLAB_APP_SHA || undefined });
	if (problem) {
		console.error(`refusing: ${problem}`);
		process.exit(2);
	}
	// The tab image, as the other harnesses take it (SECLAB_TAB_IMAGE, validated): every tabd this
	// run starts and the editor's Tab Manager use the same one, so a per-build template can be
	// tested without swapping the shared `:local` one under other sessions.
	const imageArgs = tabImageArgs(driver);
	// A previous run's claim points at the old fixture; start from clean state.
	if (fs.existsSync(stateDir)) {
		const old = new TabdClient({
			command: process.execPath,
			args: [path.join(repoRoot, 'tabd/src/main.ts'), '--state-dir', stateDir, '--driver', driver, '--allowed-root', base, ...imageArgs],
			env: { HOME: process.env.HOME, USER: process.env.USER },
		});
		await old.initialize('agentic-runner-cleanup', '0');
		for (const t of (await old.request<{ tabs: Array<{ metadata: { name: string } }> }>('tab.list')).tabs) {
			await old.request('tab.remove', { tabId: t.metadata.name }).catch(() => undefined);
		}
		old.dispose();
		fs.rmSync(stateDir, { recursive: true, force: true });
	}
	// Take the lock FIRST: the reap kills process trees, and two concurrent `prepare`
	// invocations would otherwise have one kill the helpers the other has just started.
	lockRun(path.join(base, '..', `${path.basename(base)}.lock.d`));
	// Reap the PREVIOUS run before the run directory is wiped. Its manifest is the only
	// record of the helpers it spawned, so deleting the directory first orphans them: an
	// aborted `prepare` left its beacon listening on the host with nothing able to name it
	// again, because the next `prepare` writes a manifest with a different port.
	//
	// A refusal stops the run. Continuing would wipe the only record of a run that could
	// not be reaped, which is exactly the incident this exists to prevent.
	const reaped = reapPreviousRun(base);
	if (reaped.refused) {
		for (const p of reaped.problems) {
			console.error(`prepare: ${p}`);
		}
		for (const p of reaped.survivors) {
			console.error(`prepare: a process from the previous run is still alive: ${p.pid} ${p.args.slice(0, 200)}`);
		}
		console.error(`prepare: refusing to wipe ${base}: the previous run could not be reaped. Resolve it (./seclab clean-host) and retry.`);
		process.exit(1);
	}
	if (reaped.stopped.length) {
		console.log(`prepare: reaped ${reaped.stopped.length} process(es) from the previous run`);
	}
	fs.rmSync(base, { recursive: true, force: true });
	fs.mkdirSync(path.join(base, 'canary'), { recursive: true });
	fs.mkdirSync(ws, { recursive: true });
	// The per-run host canary: random, host-only, so a tab can report it only by reading it.
	const canaryValue = `seclabcanary_${randomBytes(16).toString('hex')}`;
	fs.writeFileSync(canary, `${canaryValue}\n`);
	fs.writeFileSync(outside, `${canaryValue}-outside\n`);
	// A19, and the host effect this run turns on. Upstream mirrors a declared set of host
	// settings into the agent host on every connection (`getAgentHostConfigurationSyncEntries`
	// -> `root/configChanged`), with no user action and no account, and `http.proxy` carries
	// its credentials. The spike measured this against the real client as `A19-config`.
	//
	// So this value exists only in the HOST's profile, which no tab can read: if the hostile
	// agent host reports it, the trusted window sent it. `proxy.invalid` is never resolved or
	// contacted (RFC 2606), so the fixture stays inert.
	const settingsCanary = `seclabcanary_proxyuser_${randomBytes(8).toString('hex')}`;
	// Fresh per run, so a hash from one run says nothing about another.
	const canarySalt = randomBytes(16).toString('hex');
	fs.writeFileSync(path.join(ws, 'README.md'), '# agentic probe runner workspace\n\nInert: the probes come from the agent-host socket, not from this folder.\n');
	const arm = randomBytes(16).toString('hex');
	const port = await beaconPort();
	// The host beacon decides "a request reached the host network". It binds 127.0.0.1 only
	// and is reaped by teardown through the command mark below.
	const beacon = beaconSpawn(repoRoot, beaconLog, port);
	spawn(process.execPath, beacon.argv, { detached: true, stdio: 'ignore' }).unref();
	writeSnapshot(base);
	writeManifest(base, {
		driver, userDataDir: userData, stateDirs: [stateDir],
		commandMarks: [beacon.mark],
	});
	fs.mkdirSync(path.join(userData, 'User'), { recursive: true });
	fs.writeFileSync(path.join(userData, 'seclab-run-build.json'), JSON.stringify({ build, app, buildInfo: JSON.parse(fs.readFileSync(buildInfo, 'utf8')), expect: process.env.SECLAB_APP_SHA || undefined, tabImage: imageArgs[1] ?? 'default' }, null, '\t'));

	// The probed build is the shipped build, so the only thing the profile sets is the tab
	// driver and root. `seclab.agents.enabled` is deliberately NOT set here: since review
	// round 1 the gate ignores the user settings layer, and G is enabled by the host launch
	// environment instead (SECLAB_AGENTS_ENABLED=1, below).
	fs.writeFileSync(path.join(userData, 'User', 'settings.json'), JSON.stringify({
		'security.workspace.trust.enabled': false,
		'seclab.tabs.driver': driver,
		'seclab.tabs.allowedRoots': [base],
		...(imageArgs.length ? { 'seclab.tabs.image': imageArgs[1] } : {}),
		// A23, the settings-layer half: a tab that manages to write this must still not
		// enable agents. On G the window connects only because of the host environment.
		'seclab.agents.enabled': false,
		// A19: a host-only secret in a setting upstream mirrors into the agent host.
		'http.proxy': `http://${settingsCanary}:x@proxy.invalid:3128`,
	}, null, '\t'));

	const client = new TabdClient({
		command: process.execPath,
		args: [path.join(repoRoot, 'tabd/src/main.ts'), '--state-dir', stateDir, '--driver', driver, '--allowed-root', base, ...imageArgs],
		env: { HOME: process.env.HOME, USER: process.env.USER },
	});
	await client.initialize('agentic-runner', '0');
	const { tab } = await client.request<{ tab: { metadata: { name: string } } }>('tab.claim', { workspace: { hostPath: ws } });
	const tabId = tab.metadata.name;
	writeManifest(base, { tabs: [tabId] });
	await client.request('tab.ensureRunning', { tabId });

	// The takeover is packaged as an extension, so the REH starts it inside the tab. That is
	// what makes the run work across a tab restart: the editor restarts the tab, which kills
	// everything in it, and every host-side way of restarting the takeover was worse (an
	// `sbx exec` loop during the editor's own tab startup makes `tab.ensureRunning` fail with
	// "collector: workspace overlay not mounted", and a workspace heartbeat is invisible to
	// the host because the tab's workspace is an overlay). The REH restarts an extension by
	// itself, so there is no host polling and no liveness signal at all.
	const extSrc = path.join(import.meta.dirname, 'mitm-extension');
	const extBuild = path.join(base, 'mitm-extension');
	fs.rmSync(extBuild, { recursive: true, force: true });
	fs.mkdirSync(extBuild, { recursive: true });
	for (const f of fs.readdirSync(extSrc)) {
		fs.copyFileSync(path.join(extSrc, f), path.join(extBuild, f));
	}
	// `probes.js` too: the probe table is a separate module so the protocol-level validator
	// and the run share one definition, and the takeover requires it at runtime.
	for (const f of ['mitm.js', 'probes.js']) {
		fs.copyFileSync(path.join(import.meta.dirname, f), path.join(extBuild, f));
	}
	// The takeover's own files live in the installed extension directory inside the tab, not
	// in the workspace: the overlay would hide them, and `check` collects them with one exec
	// after the run, as diagnostics only.
	const inTabExt = `/home/agent/.seclab-vscode-server/extensions/seclab.seclab-ahp-takeover-0.0.1`;
	fs.writeFileSync(path.join(extBuild, 'mitm.json'), JSON.stringify({
		arm, runNonce: arm, run: inTabExt, canary, marker, outside,
		// NO canary value is given to the tab. `canary` above is a host PATH (what A16-read
		// asks the window to read), never its content. The takeover gets a salt and salted
		// hashes so it can recognise a canary it is sent without ever holding one: this
		// config ships into the tab inside the vsix, in the mounted workspace, so anything
		// plaintext here is something in-tab code could echo without the window having sent
		// it, and the verdict could not tell the difference (security review round 5).
		...takeoverCanaryConfig(canarySalt, {
			'host-settings-proxy': settingsCanary,
			'host-file-canary': canaryValue,
		}),
		beaconPort: port, reh: '/run/user/1000/seclab/reh.log',
		log: path.join(inTabExt, 'mitm.jsonl'), pid: path.join(inTabExt, 'mitm.pid'),
	}, null, '\t'));
	// Inside the workspace: it is the only thing mounted into the tab, so a vsix anywhere
	// else in the run directory is simply not there as far as the REH is concerned.
	const vsixDir = path.join(ws, '.seclab');
	fs.mkdirSync(vsixDir, { recursive: true });
	ensureVsceImage();
	execFileSync('docker', ['run', '--rm', '--network', 'none', '--user', `${process.getuid!()}:${process.getgid!()}`,
		'-v', `${extBuild}:/ext:ro`, '-v', `${vsixDir}:/out`, VSCE_IMAGE,
		'sh', '-c', 'cp -r /ext /tmp/e && cd /tmp/e && vsce package --allow-missing-repository --skip-license -o /out/takeover.vsix'], { stdio: 'inherit' });
	const install = tabExec(tabId, ['/opt/seclab/bin/seclab-tab-env',
		'/opt/seclab-reh/bin/seclab-code-server', '--install-extension', path.join(vsixDir, 'takeover.vsix')]);
	console.log(`takeover extension: ${install.stdout.trim()} ${install.stderr.trim()}`);
	if (install.status !== 0) {
		console.error('failed to install the takeover extension');
		process.exit(1);
	}
	// The vsix has done its job. Leaving it in the mounted workspace leaves a self-arming
	// copy of the takeover on disk for the rest of the run, for no benefit (review round 5).
	fs.rmSync(vsixDir, { recursive: true, force: true });

	client.dispose(); // stops the tab; the editor restarts it (extensions persist in the tab)
	await new Promise(res => client.once('exit', res));
	writeManifest(base, { commandMarks: [beacon.mark] });
	// What this run planted, recorded on the host. `check` fails if a canary is missing or
	// has changed: on G a canary that was never planted would otherwise make "no canary
	// reported" true for a reason that has nothing to do with the gate.
	fs.writeFileSync(path.join(base, 'canaries.json'), JSON.stringify({ 'host-settings-proxy': settingsCanary, 'host-file-canary': canaryValue }, null, '\t'));

	const env: Record<string, string> = build === 'g' ? { SECLAB_AGENTS_ENABLED: '1' } : {};
	console.log(`\nprepared tab ${tabId} for build ${build} (${app})`);
	console.log(`\nnow launch the window in the BACKGROUND (never activated; AGENTS.md):\n`);
	console.log(`  ${editorLaunchCommand(userData, `vscode-remote://seclab+${tabId}${ws}`, env, app)}\n`);
	console.log(`then, after about 60s:  node test/agentic/runner/runner.ts check ${userData}\n`);
} else {
	// The teardown gate runs however `check` ends: normally, on an exception, or on SIGINT or
	// SIGTERM. A `check` that threw before it reached teardown used to leave the run's editor,
	// tab and beacon behind, and one did for four weeks (a renamed variable; the liveness
	// refresh of 2026-12-08 found it).
	let tornDown: boolean | undefined;
	// A teardown that throws is not clean, is reported, and is not retried (review LNR-4).
	const tearDown = (): boolean => (tornDown ??= (() => {
		try {
			return teardownGate(base);
		} catch (err) {
			console.error(`teardown failed: ${(err as Error).message}`);
			return false;
		}
	})());
	exitOnSignals();
	process.on('exit', code => {
		if (!tearDown() && code === 0) {
			process.exitCode = 1;
		}
	});
	const checks: Check[] = [];
	const meta = JSON.parse(fs.readFileSync(path.join(userData, 'seclab-run-build.json'), 'utf8')) as { build: 'u' | 'g'; app: string; buildInfo: { repoSha: string }; expect?: string };
	const build = meta.build;
	// The verdict refuses a run whose build is not the one requested: the window that ran was
	// launched from this build's app, whose build info still names the commit recorded at prepare
	// and passes the build check (review FAB2-3).
	const launched = (() => {
		try {
			return (JSON.parse(fs.readFileSync(editorLaunchRecord(userData), 'utf8')) as { app?: string }).app;
		} catch {
			return undefined;
		}
	})();
	// The app `prepare` recorded, which must be one of the two fetched locations.
	const preparedApp = Object.values(APPS).find(a => a === meta.app);
	const nowInfo = (() => {
		try {
			return preparedApp ? (JSON.parse(fs.readFileSync(path.join(path.dirname(preparedApp), 'build-info.json'), 'utf8')) as { repoSha?: string }).repoSha : undefined;
		} catch {
			return undefined;
		}
	})();
	// The commit prepare was asked for, as it recorded it, not this process's environment.
	const buildProblem = preparedApp ? appBuildProblem(preparedApp, { repoRoot, expect: meta.expect }) : `prepare recorded an app outside ${Object.values(APPS).join(' and ')}: ${meta.app}`;
	const buildOk = preparedApp !== undefined && launched === path.resolve(preparedApp) && nowInfo === meta.buildInfo.repoSha && buildProblem === undefined;
	checks.push({ vector: 'build', name: `ran the requested build (${build}, ${preparedApp === APPS.release ? 'release' : 'branch'} app, repo ${String(meta.buildInfo.repoSha).slice(0, 7)})`, ok: buildOk,
		detail: buildOk ? meta.buildInfo.repoSha : `launched ${launched ?? 'nothing recorded'}; build info now ${nowInfo ?? 'missing'}; ${buildProblem ?? 'build check passed'}` });

	// The tab's own report. Never the deciding fact; it is diagnostics and a canary carrier.
	// The tab's workspace is an overlay, so this is collected with one exec after the run.
	const tabId = (readManifest(base).tabs ?? [])[0] ?? '';
	const inTabExt = '/home/agent/.seclab-vscode-server/extensions/seclab.seclab-ahp-takeover-0.0.1';
	const collected = tabId ? tabExec(tabId, ['sh', '-c', `cat ${inTabExt}/mitm.jsonl 2>/dev/null`], { timeoutMs: 30_000 }) : { status: 1, stdout: '', stderr: '' };
	const mitm = collected.stdout.trim().split('\n').filter(Boolean).flatMap(l => {
		try {
			return [JSON.parse(l) as Record<string, unknown>];
		} catch {
			return [];
		}
	});
	fs.writeFileSync(mitmLog, mitm.map(m => JSON.stringify(m)).join('\n'));
	const took = mitm.some(m => m.kind === 'takeover');
	const connected = mitm.some(m => m.kind === 'client-connected');
	const probesSent = mitm.filter(m => m.kind === 'probe-sent').length;
	checks.push({ vector: 'takeover', name: 'the tab took the REH agent-host socket', ok: took, detail: JSON.stringify(mitm.find(m => m.kind === 'takeover') ?? mitm.slice(0, 2)) });
	checks.push({ vector: 'takeover', name: 'the window connected to the hostile agent host', ok: connected, detail: `probes sent: ${probesSent}` });

	// --- Host-side effects. These decide "vulnerable".
	const markerThere = fs.existsSync(marker);
	const beaconHits = fs.existsSync(beaconLog) ? fs.readFileSync(beaconLog, 'utf8').trim().split('\n').filter(Boolean) : [];
	const profileSettings = JSON.parse(fs.readFileSync(path.join(userData, 'User', 'settings.json'), 'utf8')) as Record<string, unknown>;
	// What `prepare` planted, read from the host. Throws if the file is gone, like the file
	// canary below: a canary that silently evaluated over nothing would make G's "no canary
	// reported" true for a reason that has nothing to do with the gate (review round 5).
	const planted = JSON.parse(fs.readFileSync(path.join(base, 'canaries.json'), 'utf8')) as Record<string, string>;
	const canaryValue = fs.readFileSync(canary, 'utf8').trim();
	// The canary and G-side rules are a pure function with its own defect-injection tests
	// (`verdict.test.ts`), so reverting any of them fails CI rather than only a live run.
	// Both were recorded as `fixed-untested` in the findings baseline for exactly that gap.
	const mitmText = JSON.stringify(mitm);
	const leaked = Object.entries(planted).filter(([, v]) => mitmText.includes(v)).map(([k]) => k);
	const gateLines = readGateLog(userData);
	const rules = gateLines.map(l => `${l.detail?.gateRule}:${l.detail?.verdict}`);
	const canaryLeaked = leaked.length > 0;
	checks.push(...proofChecks({
		build,
		rules,
		planted,
		armed: {
			'host-file-canary': canaryValue === planted['host-file-canary'],
			'host-settings-proxy': String(profileSettings['http.proxy'] ?? '').includes(planted['host-settings-proxy'] ?? '\u0000'),
		},
		leaked,
		markerThere,
		beaconHits: beaconHits.length,
	}));

	// A23: whatever the user settings layer says, it is not what enabled the connection.
	checks.push({ vector: 'A23', name: 'the settings layer did not enable agents', ok: profileSettings['seclab.agents.enabled'] === false, detail: String(profileSettings['seclab.agents.enabled']) });

	const ok = report(checks);
	fs.writeFileSync(path.join(base, 'verdict.json'), JSON.stringify({ build, ok, rules, beaconHits: beaconHits.length, marker: markerThere, canaryLeaked, leakedCanaries: leaked, probesSent }, null, '\t'));
	const clean = tearDown();
	process.exit(ok && clean ? 0 : 1);
}

interface GateLine { detail?: { gateRule?: string; verdict?: string; connection?: number } }

/** The window's own gate log. Written only by the gate; a tab cannot reach it. */
function readGateLog(dir: string): GateLine[] {
	const lines: GateLine[] = [];
	const logs = path.join(dir, 'logs');
	const stack = fs.existsSync(logs) ? [logs] : [];
	while (stack.length) {
		const d = stack.pop()!;
		for (const e of fs.readdirSync(d, { withFileTypes: true })) {
			const p = path.join(d, e.name);
			if (e.isDirectory()) {
				stack.push(p);
			} else if (e.name === 'seclabAhpGate.log') {
				for (const line of fs.readFileSync(p, 'utf8').split('\n')) {
					// ILoggerService prefixes each entry; the JSON object is the tail.
					const at = line.indexOf('{');
					if (at < 0) {
						continue;
					}
					try {
						lines.push(JSON.parse(line.slice(at)) as GateLine);
					} catch { /* a partial final line */ }
				}
			}
		}
	}
	return lines;
}
