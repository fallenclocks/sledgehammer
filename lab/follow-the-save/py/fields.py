# fields.py <moment.json> <trace.txt> [--file <copy of a free game>] [--out fields.txt]: the fields that went into the save, one line each.
# Counts go to the screen; the list with values stays in the output file, which is private.
import sys, struct, collections, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flow import *
def main(a):
    if '--file' in a:
        import json; m = json.load(open(a[1])); sn = Snap(a[a.index('--file') + 1]); sn.base = int(m['base'], 16); b = sn.read(sn.base, 4096); e = struct.unpack_from('<I', b, 0x3c)[0]; sn.end = sn.base + struct.unpack_from('<I', b, e + 80)[0]
    else:
        from live import Live; sn = Live(a[1])
    T = Trace(a[2], sn); out = open(a[a.index('--out') + 1], 'w') if '--out' in a else None; seen = set()
    for d in T.files + T.streams:
        k = tokens(T, d); c = collections.Counter(t['kind'] for t in k); src = [t for t in k if t['src']]; new = [t for t in src if t['src'][0][:2] not in seen]
        name = d['path'].replace('\\', '/').split('/')[-1] if 'path' in d else 'buffer %x' % d['site']
        by = sum(t['n'] for t in src); obj = collections.Counter()
        for t in src: s = t['src'][0]; q = T.acc.get(s[0]) or T.acc.get(T.block(s[0])); obj[q[2] if q else 0] += 1
        print('%-24s %8d bytes, %6d pieces, %6d with a source (%d not seen before, %3.0f%% of the bytes), from %d objects; %s' % (name, len(d['bytes']), len(k), len(src), len(new), 100 * by / max(1, len(d['bytes'])), len(obj), dict(c)))
        for t in src: seen.add(t['src'][0][:2])
        if out:
            out.write('# %s\n' % name)
            for t in k:
                if t['src']: s = t['src'][0]; q = T.acc.get(s[0]) or T.acc.get(T.block(s[0])) or (0,) * 6; v = sn.read(s[0], min(s[1], 8)); vt = sn.u64(q[2]) or 0; out.write('%d %d %s %x size %d %s object %x class %s at +%x read by %x value %s float %d\n' % (t['at'], t['n'], s[2], s[0], s[1], T.path(s[0]), q[2], '%x' % (vt - sn.base) if sn.base <= vt < sn.end else '-', s[0] - q[2], q[4] - sn.base if q[4] else 0, v.hex() if v else '-', q[1]))
                else: out.write('%d %d %s %s\n' % (t['at'], t['n'], t['kind'], d['bytes'][t['at']:t['at'] + min(t['n'], 16)].hex()))
    print('all together: %d different cells' % len(seen))
main(sys.argv)
