# compare.py <trace.txt> <data.bin> [nodes.json] [--moment moment.json | --file copy --base hex] : holds what the copy wrote against the real save.
# data.bin is the unpacked save; nodes.json a list of {name, offset, size} that index it. Counts only.
import sys, os, json, collections, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flow import *
class None_:  # the memory is not needed for this
    base = 0; end = 0
def place(D, B, hint):
    """pieces of B that stand in D: list of (at in B, at in D, length)"""
    out = []; i = 0; n = len(B); W = 24; misses = 0
    while i + W <= n:
        w = B[i:i + W]
        if len(set(w)) < 5: i += 8; continue
        p = D.find(w, hint, hint + 400000) if hint is not None else -1
        if p < 0: p = D.find(w)
        if p < 0:
            i += 8; misses += 1
            if misses > 400: break
            continue
        # back and forward
        a, b = i, p
        while a > 0 and b > 0 and B[a - 1] == D[b - 1] and (not out or a > out[-1][0] + out[-1][2]): a -= 1; b -= 1
        e, f = i + W, p + W
        while e < n and f < len(D):
            k = 4096
            while k and B[e:e + k] != D[f:f + k]: k //= 2
            if k: k = min(k, n - e, len(D) - f); e += k; f += k
            if e >= n or f >= len(D): break
            if B[e] != D[f]:
                # a few bytes that differ, then the same again
                g = next((g for g in range(1, 17) if B[e + g:e + g + 12] == D[f + g:f + g + 12] and len(B[e + g:e + g + 12]) == 12), None)
                if g is None: break
                e += g; f += g
        out.append((a, b, e - a)); hint = f; i = e
    return out
def main(a):
    T = Trace(a[1], None_()); D = open(a[2], 'rb').read(); N = []
    if len(a) > 3 and a[3].endswith('.json'):
        j = json.load(open(a[3])); j = j.get('nodes', j) if isinstance(j, dict) else j; N = [(x['offset'], x['size'], x['name']) for x in j]
    same = bytearray(len(D)); src = {}; hint = None
    for d in sorted(T.files + T.streams, key=lambda d: d['steps'][0] if d['steps'] else 0):
        B = d['bytes']; L = d['labels']
        for i, p, n in place(D, B, hint):
            hint = p + n
            for k in range(n):
                if B[i + k] == D[p + k]:
                    if same[p + k] < 2: same[p + k] = 1
                    s = T.src(L[i + k])
                    if s: same[p + k] = 2; src.setdefault(p + k, L[i + k])
    print('save: %d bytes; written the same in the copy: %d (%.1f%%); of them with a known place in memory: %d' % (len(D), sum(1 for x in same if x), 100 * sum(1 for x in same if x) / len(D), sum(1 for x in same if x == 2)))
    for o, s, name in sorted(N, key=lambda x: -x[1])[:40]: print('  %-34s %9d bytes, same %5.1f%%, with a place %5.1f%%' % (name, s, 100 * sum(1 for x in same[o:o + s] if x) / max(1, s), 100 * sum(1 for x in same[o:o + s] if x == 2) / max(1, s)))
    if '--out' in a:
        json.dump({'src': {str(k): '%x' % v for k, v in src.items()}}, open(a[a.index('--out') + 1], 'w'))
main(sys.argv)
