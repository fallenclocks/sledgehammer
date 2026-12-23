# Score class recovery without type names against a program's own type names.
# usage: python run.py <name> <program.exe> <private work folder>
# Everything it writes, including the copy of the program with its type names wiped, stays in the
# work folder. Only the printed counts may be shared. The copy is never started and is deleted at the end.
import os, subprocess, sys, time
here = os.path.dirname(os.path.abspath(__file__))
name, exe, work = sys.argv[1], os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])
for d in ('raw', 'tmp'): os.makedirs(os.path.join(work, d), exist_ok=True)
tool = os.path.join(os.environ.get('CARGO_TARGET_DIR', os.path.join(here, 'target')), 'release', 'nortti' + ('.exe' if os.name == 'nt' else ''))
raw = lambda x: os.path.join(work, 'raw', name + x)
tmp = lambda x: os.path.join(work, 'tmp', name + x)
py = lambda s, *a: [sys.executable, '-I', os.path.join(here, 'py', s), *a]
def step(what, cmd):
    t = time.time(); r = subprocess.run(cmd, cwd=work, capture_output=True, text=True, encoding='utf-8', errors='replace', env={**os.environ, 'PYTHONUTF8': '1'})
    print(f'--- {what}: {time.time() - t:.0f} s, exit {r.returncode}', flush=True); print(r.stdout[-6000:]); print(r.stderr[-3000:])
    if r.returncode: sys.exit(1)
try:
    step('answer key from the real type names', py('key.py', exe, raw('.key.json')))
    step('copy with the type names wiped', py('hide.py', exe, raw('.key.json'), tmp('.bin')))
    step('what Sledgehammer does today', [tool, 'base', tmp('.bin'), raw('.base.json')])
    step('walk every function', [tool, 'events', tmp('.bin'), tmp('.ev'), tmp('.str')])
    step('the method', py('infer.py', tmp('.bin'), tmp('.ev'), raw('.out.json')))
    step('score', py('eval.py', name))
    step('names from strings', py('words.py', name))
finally:
    for x in ('.bin', '.ev', '.str'):
        if os.path.exists(tmp(x)): os.remove(tmp(x))
