# poke.py: tests the places that a trace names by changing them. A changed cell has to change exactly the bytes of the save that are said to come from it.
# This proves the way from the cell into the file. It does NOT prove that the cell is the live value: a copy made for saving passes too.
# usage: python poke.py pick <moment.json> <saved.txt> <save.bin> <nodes.json> <out> [--fields 400] [--seed 1] [--at <class table>:<offset>]
#        saveflow <moment.json> resume <as before> --poke <out>.poke --look <out>.bin --saved <changed.txt>
#        python poke.py check <saved.txt> <changed.txt> <save.bin> <nodes.json> <out>
# pick: random 4-byte fields with one source each, spread over the nodes; with --at that field of every object of a class, also where an index chose it.
# As a counter-test make the same run without --poke: then the changed bytes must not be found.
import array, collections, json, random, struct, sys
from live import Live
SET, VIA, MANY = 1 << 63, 1 << 62, (1 << 64) - 1
def parts(path, labels):
    with open(path) as f:
        for l in f:
            if l.startswith('STREAM'): p = l.split(); f.readline(); x = f.readline(); yield int(p[1], 16), int(p[3]), array.array('Q', (int(t, 16) for t in x.split())) if labels else None
            elif labels and l.startswith('SET '): p = l.split(); yield None, int(p[1], 16), [int(x, 16) for x in p[2:]]
def owners(N, n):
    o = array.array('i', [-1]) * n                    # the innermost node of every byte
    for k in sorted(range(len(N)), key=lambda k: -N[k]['size']): a, z = N[k]['offset'], N[k]['size']; o[a:a + z] = array.array('i', [k]) * z
    return o
def simple(L, D, i, s, why):
    """whether the 4 bytes at s are a plain value that may be changed"""
    v, f = struct.unpack('<I', D[i:i + 4])[0], abs(struct.unpack('<f', D[i:i + 4])[0])
    no = 'not as in the save' if L.read(s, 4) != D[i:i + 4] else 'not writable' if not L.writable(s) else 'pointer' if L.is_ptr(s) else 'count or size' if v <= 64 else 'hash or text' if v >= 1 << 24 and not 1e-5 < f < 1e7 or sum(32 <= c < 127 for c in D[i:i + 4]) >= 3 else None
    if no: why[no] += 1
    return no is None
def pick(moment, saved, save, nodes, out, fields=400, seed=1, at=None):
    L = Live(moment); D = open(save, 'rb').read(); N = json.load(open(nodes)); own = owners(N, len(D)); src = array.array('Q', bytes(8 * len(D))); sets = {}; random.seed(int(seed)); why = collections.Counter()
    for a, n, l in parts(saved, True):
        if a is None: sets[n] = l
        else: src[a:a + n] = l
    data = lambda l: [] if l in (0, MANY) else [x for x in (sets.get(l, []) if l & SET else [l]) if not x & VIA]
    if at:
        table, off = (int(x, 16) for x in at.split(':')); cells = {}
        for i in range(len(D)):
            for s in data(src[i]):
                if s not in cells and L.u64(s - off) == L.base + table: cells[s] = i
        chosen = random.sample(sorted(cells), min(int(fields), len(cells)))
    else:
        by = collections.defaultdict(dict)
        for i in range(len(D) - 3):
            s = src[i]
            if s and not s & (SET | VIA | 3) and all(src[i + k] == s + k for k in (1, 2, 3)) and simple(L, D, i, s, why): by[own[i]].setdefault(s, i)
        pool = [random.sample(sorted(m), min(40, len(m))) for m in by.values()]; chosen = []; seen = set()
        for r in range(40):
            for c in pool:
                if len(c) > r and len(chosen) < int(fields) and c[r] not in seen: chosen.append(c[r]); seen.add(c[r])
        print(sum(map(len, by.values())), 'candidates in', len(by), 'nodes; left out', dict(why))
    low = set(chosen); pred = {}; unsure = 0; P = bytearray(D)
    for i, l in enumerate(src):
        d = data(l); hit = [s for s in d if s in low]
        if hit and len(d) == 1: pred[i] = hit[0]; P[i] ^= 1
        elif hit: unsure += 1
    with open(out + '.poke', 'w') as f:
        for s in chosen: b = L.read(s, 4); f.write('%x %02x%s\n' % (s, b[0] ^ 1, b[1:].hex()))
    open(out + '.bin', 'wb').write(P); json.dump(pred, open(out + '.json', 'w')); print(len(chosen), 'fields,', len(pred), 'bytes of the save should change,', unsure, 'more come from a changed byte and others')
def check(saved, changed, save, nodes, out):
    n = len(open(save, 'rb').read()); N = json.load(open(nodes)); own = owners(N, n); pred = {int(i): s for i, s in json.load(open(out + '.json')).items()}; was, now = bytearray(n), bytearray(n)
    for path, c in ((saved, was), (changed, now)):
        for a, z, _ in parts(path, False): c[a:a + z] = b'\1' * z
    miss = [i for i in pred if not now[i]]; lost = [i for i in range(n) if was[i] and not now[i] and i not in pred]; name = lambda i: N[own[i]]['name'] if own[i] >= 0 else 'no node'
    print(f'{len(pred) - len(miss)} of {len(pred)} bytes changed as predicted; {len(set(pred.values()) - {pred[i] for i in miss})} of {len(set(pred.values()))} fields right everywhere; {len(lost)} other bytes no longer match')
    for t, x in (('not as predicted', miss), ('no longer match', lost)):
        if x: print(' ', t, 'by node:', collections.Counter(map(name, x)).most_common(12))
a = sys.argv[2:]; opt = {}
while '--fields' in a or '--seed' in a or '--at' in a: i = next(i for i, x in enumerate(a) if x in ('--fields', '--seed', '--at')); opt[a[i][2:]] = a[i + 1]; del a[i:i + 2]
{'pick': pick, 'check': check}[sys.argv[1]](*a, **opt)
