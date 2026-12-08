// Regression test for the teardown miss of 2026-11-04 (from the RPC-lockdown session).
//
// The unpatched proof run left an orphaned editor on the user's desktop, running the
// unpatched build with the armed rogue extension installed, and the post-run check
// reported the host clean: it had no idea processes existed.
//
// This plants a process tree whose root carries the run's user-data-dir (as the editor's
// does) and a child that does not (as an Electron helper or tabd's `sbx exec` stream may
// not), and asserts that verify stops both and only then reports clean. A clean run must
// still verify clean, and the caller's own process must never be touched.
//   node test/containment/teardown.test.ts

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { checkIsolatedProfile, NODE_IMAGE, repoRoot } from '../harness.ts';
import { sensorOwner } from '../../tabd/src/obs/falco.ts';
import { awaitGone, hostFalcoOrphans, removeSensorsWithin, reapPreviousRun, runLeftovers, runProcesses, strayHelpers, verifyTeardown, writeManifest, writeSnapshot } from './teardown.ts';

const repo = path.resolve(import.meta.dirname, '../..');
const base = path.join(repo, '.work', 'teardown-test');
fs.rmSync(base, { recursive: true, force: true });
const runDir = path.join(base, 'run');
const udd = path.join(base, 'udd');
fs.mkdirSync(runDir, { recursive: true });
fs.mkdirSync(udd, { recursive: true });
writeManifest(runDir, { userDataDir: udd, tabs: [] });

let failures = 0;
const check = (name: string, ok: boolean, detail = ''): void => {
	if (!ok) {
		failures++;
	}
	console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  ${detail}` : ''}`);
};
const alive = (pid: number): boolean => {
	// ps, not kill(pid, 0): a killed child of ours lingers as a reapable zombie.
	const r = spawnSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' });
	return r.status === 0 && !!r.stdout.trim() && !r.stdout.trim().startsWith('Z');
};

writeSnapshot(runDir);
// The stand-in editor is a script launched with the flag as a script argument, so it
// stays in argv and shows in ps (macOS `sleep` rejects extra arguments, and `sh -c` execs
// and drops them: both earlier stubs planted nothing and the test passed vacuously). It
// forks a helper whose argv does not name the run.
const stub = path.join(runDir, 'editor-stub.js');
fs.writeFileSync(stub, `const { spawn } = require('node:child_process');
const c = spawn(process.execPath, ['-e', 'process.on("SIGTERM", () => {}); setTimeout(() => {}, 600000)'], { stdio: 'ignore' });
require('node:fs').writeFileSync(process.argv[3], String(c.pid));
process.on('SIGTERM', () => {}); // a stubborn editor: needs SIGKILL
setTimeout(() => {}, 600000);
`);
const childPidFile = path.join(runDir, 'child.pid');
const editor = spawn(process.execPath, [stub, `--user-data-dir=${udd}`, childPidFile], { detached: true, stdio: 'ignore' });
editor.unref();
for (let i = 0; i < 50 && !fs.existsSync(childPidFile); i++) {
	spawnSync('sleep', ['0.1']);
}
const helper = Number(fs.readFileSync(childPidFile, 'utf8'));
check('planted editor and helper are running', alive(editor.pid!) && alive(helper));
// Decoys that must survive (T-1): a concurrent run's profile sharing our prefix, and a
// process that merely names the run dir (the user's editor or a `tail` on a run log).
const decoyStub = path.join(base, 'decoy.js');
fs.writeFileSync(decoyStub, 'setTimeout(() => {}, 600000);\n');
const decoys = [
	spawn(process.execPath, [decoyStub, `--user-data-dir=${udd}2`], { detached: true, stdio: 'ignore' }),
	spawn(process.execPath, [decoyStub, path.join(runDir, 'run.log')], { detached: true, stdio: 'ignore' }),
];
decoys.forEach(d => d.unref());
spawnSync('sleep', ['0.5']);
const seen = runProcesses(runDir).map(p => p.pid);
check('the helper is attributed to the run through its parent', seen.includes(editor.pid!) && seen.includes(helper), JSON.stringify(seen));
check('the caller is never attributed to the run', !seen.includes(process.pid));
check('a prefix-sharing profile and a bare run-dir mention are not attributed (T-1)', !decoys.some(d => seen.includes(d.pid!)));

const checks = verifyTeardown(runDir);
const proc = checks.find(c => c.name.startsWith('no process'));
check('verify reports the process check as passed after stopping the tree', proc?.ok === true, proc?.detail);
spawnSync('sleep', ['0.5']);
check('the SIGTERM-ignoring editor is gone', !alive(editor.pid!));
check('its helper is gone', !alive(helper));
check('the decoys are untouched', decoys.every(d => alive(d.pid!)));
check('the run user-data-dir was removed', !fs.existsSync(udd));
check('verify passes overall', checks.every(c => c.ok), checks.filter(c => !c.ok).map(c => `${c.name}: ${c.detail}`).join(' | '));

writeSnapshot(runDir);
check('a clean run verifies clean', verifyTeardown(runDir).every(c => c.ok));

// PS-8: a sensor whose removal is already in progress (by its own tabd) is still listed for a
// moment, and a second `rm -f` fails at once. The gate waits for it to go, bounded; a failed
// listing never counts as gone, and one still there after the wait is reported.
{
	let clock = 0;
	const pause = (s: number) => {
		clock += s * 1000;
	};
	let polls = 0;
	const goneAfter3 = () => (++polls <= 3 ? ['seclab-falco-0123abcd-7', 'seclab-falco-ffffffff-8'] : ['seclab-falco-ffffffff-8']);
	check('PS-8: a sensor still being removed is waited for, not reported', awaitGone(['seclab-falco-0123abcd-7'], goneAfter3, pause, 20_000, () => clock) && polls === 4);
	clock = 0;
	check('PS-8: one that never goes is reported after the wait', !awaitGone(['seclab-falco-0123abcd-7'], () => ['seclab-falco-0123abcd-7'], pause, 20_000, () => clock) && clock >= 20_000);
	clock = 0;
	check('PS-8: a failed listing never counts as gone', !awaitGone(['seclab-falco-0123abcd-7'], () => undefined, pause, 5_000, () => clock));
	check('PS-8: nothing to wait for returns at once', awaitGone([], () => undefined, pause, 5_000, () => clock));
	// PS-13: one deadline covers the docker calls too: a stalled daemon (each call takes 15 s, then
	// times out) ends the wait at 20 s, each call gets only the time left, and that is not "gone".
	clock = 0;
	const budgets: number[] = [];
	const stalled = (_a: string[], ms: number) => {
		budgets.push(ms);
		clock += Math.min(ms, 15_000);
		return undefined;
	};
	const ok13 = removeSensorsWithin(['seclab-falco-0123abcd-7', 'seclab-falco-0123abcd-9'], stalled, pause, 20_000, () => clock);
	check('PS-13: a stalled docker ends at the deadline, never as gone', !ok13 && clock <= 20_000 + 250 && budgets[0] === 20_000 && budgets[1] === 5_000 && budgets.length <= 3, JSON.stringify({ clock, budgets }));
}

// OCI leftovers: a container labelled as a tab known only from the run's tabd state (not
// recorded in run.json: T-2b) is found, removed, and the run verifies clean once it's gone.
const fakeTab = `t-${'a'.repeat(26)}`;
spawnSync('docker', ['rm', '-f', `seclab-${fakeTab}`], { stdio: 'ignore' }); // from an aborted earlier run
const c = spawnSync('docker', ['run', '-d', '--rm', '--network', 'none', '--label', `seclab.tab=${fakeTab}`, '--name', `seclab-${fakeTab}`,
	NODE_IMAGE, 'sleep', '600'], { encoding: 'utf8' });
if (c.status === 0) {
	const stateDir = path.join(runDir, 'state');
	fs.mkdirSync(path.join(stateDir, 'tabs'), { recursive: true });
	fs.writeFileSync(path.join(stateDir, 'tabs', `${fakeTab}.json`), '{}');
	writeManifest(runDir, { stateDirs: [stateDir], driver: 'oci' });
	check('a leftover tab container is reported', runLeftovers(runDir).left.includes(`container seclab-${fakeTab}`), runLeftovers(runDir).left.join(', '));
	// Egress networks (2026-11-06: every sbx run left `seclab-<tab>-egress` behind): a labelled
	// one and an unlabelled one named for the tab are reported, removed, and gate the run.
	const egress = `seclab-${fakeTab}-egress`, unlabelled = `seclab-${fakeTab}-net`;
	for (const [n, label] of [[egress, true], [unlabelled, false]] as const) {
		spawnSync('docker', ['network', 'rm', n], { stdio: 'ignore' });
		spawnSync('docker', ['network', 'create', ...(label ? ['--label', `seclab.tab=${fakeTab}`] : []), '--', n], { stdio: 'ignore' });
	}
	const nl = runLeftovers(runDir).left;
	check('a leftover egress network (labelled) and a tab-named unlabelled network are reported', nl.includes(`network ${egress}`) && nl.includes(`network ${unlabelled}`), nl.join(', '));
	const before = verifyTeardown(runDir, { snapshot: false });
	check('verify removes them and passes', before.every(x => x.ok), before.filter(x => !x.ok).map(x => x.detail).join(' | '));
	const nets = spawnSync('docker', ['network', 'ls', '--format', '{{.Name}}'], { encoding: 'utf8' }).stdout.split('\n');
	check('both networks are gone', !nets.includes(egress) && !nets.includes(unlabelled));
	// Re-plant a container so the original container assertions below still apply.
	spawnSync('docker', ['run', '-d', '--rm', '--network', 'none', '--label', `seclab.tab=${fakeTab}`, '--name', `seclab-${fakeTab}`, NODE_IMAGE, 'sleep', '600'], { stdio: 'ignore' });
	check('verify removes it and passes', verifyTeardown(runDir, { snapshot: false }).every(x => x.ok));
	check('the container is gone', !runLeftovers(runDir).left.length);

	// PS-1: Falco sensors outlived their runs for hours. An orphan whose tabd pid is dead is swept
	// whichever run left it; one tagged with the run profile's tabd state is the run's own; one
	// whose tabd still runs (a fake `tabd/src/main.ts` here) is someone else's and survives.
	const deadPid = (() => {
		const p = spawnSync('/bin/sh', ['-c', 'echo $$'], { encoding: 'utf8' });
		return Number(p.stdout.trim());
	})();
	const fakeTabd = path.join(base, 'tabd', 'src', 'main.ts');
	fs.mkdirSync(path.dirname(fakeTabd), { recursive: true });
	fs.writeFileSync(fakeTabd, 'setTimeout(() => undefined, 600_000);\n');
	const liveTabd = spawn(process.execPath, [fakeTabd], { stdio: 'ignore' });
	const tag = (d: string) => createHash('sha256').update(d).digest('hex').slice(0, 8);
	const profileState = path.join(udd, 'User', 'globalStorage', 'seclab.tab-manager', 'tabd');
	const sensor = (state: string, pid: number) => `seclab-falco-${tag(state)}-${pid}`;
	const orphan = sensor(path.join(base, 'gone-state'), deadPid), own = sensor(profileState, liveTabd.pid!), other = sensor(path.join(base, 'other-state'), liveTabd.pid!);
	// PS-2: a dead-looking pid from another pid namespace (owner labels not ours) is not judged.
	const foreign = sensor(path.join(base, 'foreign-state'), deadPid);
	const me = sensorOwner();
	const plant = (name: string, state: string, pid: number, owner: { host: string | undefined; boot: number } = me) => {
		spawnSync('docker', ['rm', '-f', '--', name], { stdio: 'ignore' });
		spawnSync('docker', ['run', '-d', '--rm', '--network', 'none', '--name', name, '--label', 'seclab.obs=falco', '--label', `seclab.state=${tag(state)}`,
			'--label', `seclab.pid=${pid}`, '--label', `seclab.host=${owner.host ?? ''}`, '--label', `seclab.boot=${owner.boot}`, NODE_IMAGE, 'sleep', '600'], { stdio: 'ignore' });
	};
	plant(orphan, path.join(base, 'gone-state'), deadPid);
	plant(own, profileState, liveTabd.pid!);
	plant(other, path.join(base, 'other-state'), liveTabd.pid!);
	plant(foreign, path.join(base, 'foreign-state'), deadPid, { host: 'f'.repeat(16), boot: me.boot });
	// CR16-2: the state tag hashes a path another namespace can share. A sensor with the run
	// profile's tag but foreign owner labels is not the run's: never removed, never a leftover.
	// An unlabelled one (older tabd) named for one of the run's own processes is the run's.
	const foreignSameTag = sensor(profileState, deadPid);
	plant(foreignSameTag, profileState, deadPid, { host: 'e'.repeat(16), boot: me.boot });
	const runProc = spawn(process.execPath, [fakeTabd, '--user-data-dir', udd], { stdio: 'ignore' });
	const unlabelledRun = sensor(profileState, runProc.pid!);
	plant(unlabelledRun, profileState, runProc.pid!, { host: '', boot: Number.NaN });
	const running = () => spawnSync('docker', ['ps', '--filter', 'label=seclab.obs=falco', '--format', '{{.Names}}'], { encoding: 'utf8' }).stdout.split('\n');
	check('PS-1: the planted sensors are running', [orphan, own, other, foreignSameTag, unlabelledRun].every(n => running().includes(n)), running().join(', '));
	check('CR16-2: a foreign sensor with the run profile\'s state tag is not a leftover of the run', !runLeftovers(runDir).left.includes(`container ${foreignSameTag}`), runLeftovers(runDir).left.join(', '));
	check('PS-1: a sensor tagged with the run profile\'s tabd state is the run\'s own', runLeftovers(runDir).left.includes(`container ${own}`), runLeftovers(runDir).left.join(', '));
	const ps1 = verifyTeardown(runDir, { snapshot: false });
	check('PS-1: verify removes the dead-pid orphan and the run\'s own sensor, and passes', ps1.every(x => x.ok), ps1.filter(x => !x.ok).map(x => x.detail).join(' | '));
	check('PS-1: the orphan and the run\'s sensor are gone; a live tabd\'s sensor survives', !running().includes(orphan) && !running().includes(own) && running().includes(other));
	check('PS-2: a sensor owned by another pid namespace survives though its pid is not ours', running().includes(foreign));
	check('CR16-2: verify keeps a foreign sensor with the run profile\'s tag and removes an unlabelled one named for a run process', running().includes(foreignSameTag) && !running().includes(unlabelledRun));
	check('PS-6: verify notes the foreign sensor it could not judge, without failing', ps1.some(x => x.ok && /can't judge/.test(x.name) && x.detail.includes(foreign)), ps1.map(x => x.name).join(' | ').slice(0, 200));
	// PS-3: a `ps` that prints part of the table and fails is "unknown", never "dead".
	const fakeBin = path.join(base, 'fake-bin');
	fs.mkdirSync(fakeBin, { recursive: true });
	fs.writeFileSync(path.join(fakeBin, 'ps'), '#!/bin/sh\necho "    1     0 Ss   /sbin/launchd"\nexit 1\n', { mode: 0o755 });
	const realPath = process.env.PATH;
	process.env.PATH = `${fakeBin}:${realPath}`;
	const partial = hostFalcoOrphans();
	process.env.PATH = realPath;
	check('PS-3: a failed ps leaves the sweep unknown (nothing is judged dead)', partial === undefined, JSON.stringify(partial));
	// PS-4: clean-host shows a failed docker listing instead of reporting the host clean.
	fs.rmSync(path.join(fakeBin, 'ps'));
	fs.writeFileSync(path.join(fakeBin, 'docker'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
	const ch = spawnSync(process.execPath, [path.join(repo, 'test', 'clean-host.ts')], { encoding: 'utf8', env: { ...process.env, PATH: `${fakeBin}:${realPath}` } });
	check('PS-4: clean-host reports a failed Falco listing', /keep\s+falco sensor\s+\(docker ps failed\)/.test(ch.stdout), ch.stdout.split('\n').filter(l => /falco|no seclab/.test(l)).join(' | ').slice(0, 200));
	spawnSync('docker', ['rm', '-f', '--', other, foreign, foreignSameTag, unlabelledRun], { stdio: 'ignore' });
	runProc.kill('SIGKILL');
	fs.rmSync(fakeBin, { recursive: true, force: true });
	liveTabd.kill('SIGKILL');
} else {
	console.log(`SKIP  OCI leftover case (docker unavailable: ${c.stderr.trim().slice(0, 80)})`);
}

// A tampered run.json is refused before anything is killed or deleted (T-4).
const victimDir = path.join(base, 'not-the-runs');
fs.mkdirSync(victimDir, { recursive: true });
fs.writeFileSync(path.join(runDir, 'run.json'), JSON.stringify({
	userDataDir: path.join(os.homedir(), 'Documents'), stateDirs: [victimDir], containers: ['copilot-bla'],
}));
const refused = verifyTeardown(runDir, { snapshot: false });
check('a run.json naming a real profile, a foreign state dir or container is refused', refused.length === 1 && !refused[0].ok
	&& /isolated profile/.test(refused[0].detail) && /state dir outside/.test(refused[0].detail) && /helper container/.test(refused[0].detail), refused.map(x => x.detail).join(' | '));
check('nothing was deleted on its say-so', fs.existsSync(victimDir));

// A mistyped `verify <dir>` (no harness run.json, or a dir outside the test roots) acts on nothing (R-2).
const stray = path.join(base, 'not-a-run');
fs.mkdirSync(stray, { recursive: true });
const noRun = verifyTeardown(stray, { snapshot: false });
check('verify on a dir without a harness run.json refuses (R-2)', noRun.length === 1 && !noRun[0].ok && /no run.json/.test(noRun[0].detail), noRun.map(x => x.detail).join(' | '));
const outside = verifyTeardown(os.homedir(), { snapshot: false });
check('verify on a dir outside the test roots refuses (R-2)', outside.length === 1 && !outside[0].ok, outside.map(x => x.detail).join(' | '));
// A command mark that is the bare run dir is refused (R-1).
fs.writeFileSync(path.join(runDir, 'run.json'), JSON.stringify({ startedAt: 'x', commandMarks: [runDir] }));
check('a bare run-dir command mark is refused (R-1)', verifyTeardown(runDir, { snapshot: false }).some(x => !x.ok && /command mark/.test(x.detail)));
// A profile path that resolves out of the test roots through a link is refused (R-3).
const link = path.join(base, 'link-out');
fs.symlinkSync(os.homedir(), link);
let linkRefused = false;
try {
	checkIsolatedProfile(path.join(link, 'sub'));
} catch {
	linkRefused = true;
}
check('a profile reached through a symlink out of the test roots is refused (R-3)', linkRefused);
fs.unlinkSync(link);

// The 2026-11-06 miss: an aborted `prepare` left its beacon listening on the host. The
// harness wipes the run directory before writing the new manifest, and the new manifest
// names a different port, so after the wipe nothing could name the old helper again. The
// fix is to reap the PREVIOUS run from its own manifest first; this plants exactly that
// shape and asserts the helper is gone before the directory is wiped.
{
	const prevDir = path.join(base, 'prev');
	fs.mkdirSync(prevDir, { recursive: true });
	const prevMark = `${path.join(repo, 'test', 'containment', 'beacon.ts')} start ${path.join(prevDir, 'beacon.log')} 18231`;
	const stale = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 600000)', ...prevMark.split(' ')], { detached: true, stdio: 'ignore' });
	stale.unref();
	// A profile under an accepted test root, as a previous run's would be: it holds the
	// armed rogue extension, so the reap must remove it too.
	const prevProfile = path.join(base, 'prev-udd');
	fs.mkdirSync(path.join(prevProfile, 'User'), { recursive: true });
	writeManifest(prevDir, { commandMarks: [prevMark], userDataDir: prevProfile });
	spawnSync('sleep', ['0.5']);
	check('a previous run\'s helper is visible through its own manifest', runProcesses(prevDir).some(p => p.pid === stale.pid));
	reapPreviousRun(prevDir);
	check('reapPreviousRun stops it before the run directory is wiped', !alive(stale.pid!));
	check('reapPreviousRun removes the previous profile (it holds the armed extension)', !fs.existsSync(prevProfile));
	// A manifest naming a profile outside the test roots must not become a licence to delete.
	// The bait is a directory this test creates and owns, never a real one: the guard in
	// front of the delete is `checkIsolatedProfile`, and a regression in it (there was one
	// in this very change) would otherwise make this test recursively delete the user's
	// data with `force: true`. The guard itself is asserted directly, below, which costs
	// nothing and risks nothing.
	const guarded = path.join(base, 'guarded');
	fs.mkdirSync(guarded, { recursive: true });
	const foreign = path.join(os.tmpdir(), `seclab-teardown-bait-${process.pid}`);
	fs.mkdirSync(foreign, { recursive: true });
	writeManifest(guarded, { commandMarks: [], userDataDir: foreign });
	const guardedResult = reapPreviousRun(guarded);
	check('reapPreviousRun refuses a manifest naming a profile outside the test roots', fs.existsSync(foreign));
	// It must SAY it refused: a silent skip is how the caller came to wipe the only record
	// of a run it had not reaped.
	check('reapPreviousRun reports the refusal rather than skipping silently', guardedResult.refused && guardedResult.problems.length > 0, guardedResult.problems.join(' | '));
	fs.rmSync(foreign, { recursive: true, force: true });
	// The guard that decides it, asserted on a real path without ever handing that path to
	// anything that deletes.
	let documentsRefused = false;
	try {
		checkIsolatedProfile(path.join(os.homedir(), 'Documents'));
	} catch {
		documentsRefused = true;
	}
	check('checkIsolatedProfile refuses a real home directory', documentsRefused);
	// And it must be a no-op, not a throw, when there is no previous run at all.
	const freshDir = path.join(base, 'fresh');
	fs.mkdirSync(freshDir, { recursive: true });
	let fresh: { stopped: unknown[]; refused: boolean } | undefined;
	try {
		fresh = reapPreviousRun(freshDir);
	} catch { /* reported below */ }
	check('reapPreviousRun on a directory with no manifest is a no-op, not a refusal', !!fresh && fresh.stopped.length === 0 && !fresh.refused);
	try {
		process.kill(stale.pid!, 'SIGKILL');
	} catch { /* gone */ }
}

for (const d of decoys) {
	try {
		process.kill(d.pid!, 'SIGKILL');
	} catch { /* gone */ }
}

// THE LEAKED-HELPER REGRESSION. A beacon was spawned, its liveness probe failed, the runner
// exited on that failure BEFORE `writeManifest`, and the listener survived with nothing
// anywhere recording it. Teardown and clean-host both reported the host clean, because both
// ask the manifest what to look for. The net must not depend on the manifest.
{
	const leakLog = path.join(runDir, 'leak.log');
	// Spawned the way the harness actually invokes helpers: a RELATIVE script path, from the
	// worktree root. The first version used an absolute path, so it validated the matcher
	// against a shape no documented procedure produces, and a real leak would still have
	// escaped (security review round 10).
	const leak = spawn(process.execPath,
		['test/containment/beacon.ts', 'start', leakLog, '18231'],
		{ cwd: repoRoot, detached: true, stdio: 'ignore' });
	leak.unref();
	const until = Date.now() + 8000;
	while (!strayHelpers().some(p => p.pid === leak.pid) && Date.now() < until) {
		spawnSync('sleep', ['0.2']);
	}
	check('a leaked helper with no manifest entry is still found', strayHelpers().some(p => p.pid === leak.pid),
		`pid ${leak.pid}`);
	try {
		process.kill(leak.pid!, 'SIGKILL');
	} catch { /* gone */ }
	const gone = Date.now() + 8000;
	while (strayHelpers().some(p => p.pid === leak.pid) && Date.now() < gone) {
		spawnSync('sleep', ['0.2']);
	}
	// ...and not always-true: once it is dead it is no longer reported.
	check('and a dead helper is not reported as a stray', !strayHelpers().some(p => p.pid === leak.pid));
}

// THE AGENTIC-RUNNER REGRESSION (liveness refresh, 2026-12-08). `runner.ts check` threw on a
// renamed variable after printing its verdict and before it called the teardown gate, for four
// weeks, so a run left its editor, tab and beacon behind. Whatever `check` does, the gate must
// run: here `check` throws at once (the run's build record is missing), and the stand-in editor
// carrying the run's profile must be gone afterwards.
{
	const arDir = path.join(base, 'ar-run');
	// A short profile under ~/.seclab-test, as the runner requires (macOS caps the socket path the
	// profile holds at 104 bytes, and a worktree path is too long; review LNR-3). Teardown removes it.
	const arUdd = path.join(os.homedir(), '.seclab-test', `tdt-ar-${process.pid}`);
	fs.mkdirSync(arUdd, { recursive: true });
	writeManifest(arDir, { userDataDir: arUdd, tabs: [] });
	writeSnapshot(arDir);
	const arEditor = spawn(process.execPath, [decoyStub, `--user-data-dir=${arUdd}`], { detached: true, stdio: 'ignore' });
	arEditor.unref();
	spawnSync('sleep', ['0.5']);
	check('agentic runner: the stand-in editor is running', alive(arEditor.pid!));
	const r = spawnSync(process.execPath, [path.join(repoRoot, 'test/agentic/runner/runner.ts'), 'check', arUdd, '--run-dir', arDir],
		{ encoding: 'utf8', timeout: 120_000 });
	check('agentic runner: a check that throws exits non-zero', r.status !== 0 && /seclab-run-build\.json/.test(r.stderr ?? ''), `status ${r.status}`);
	spawnSync('sleep', ['0.5']);
	check('agentic runner: a check that throws still tears the run down', !alive(arEditor.pid!), `pid ${arEditor.pid}`);
	check('agentic runner: and removes the run profile', !fs.existsSync(arUdd));
	try {
		process.kill(arEditor.pid!, 'SIGKILL');
	} catch { /* gone */ }
	fs.rmSync(arUdd, { recursive: true, force: true });
}

for (const pid of [editor.pid!, helper]) {
	try {
		process.kill(pid, 'SIGKILL');
	} catch { /* gone */ }
}
fs.rmSync(base, { recursive: true, force: true });
console.log(failures === 0 ? '\nteardown regression holds' : `\n${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);

