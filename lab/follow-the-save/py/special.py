# special.py: how much of a match is worth something. Bytes of a save that also stand in an unrelated save of the same game prove little; this counts the others.
# usage: python special.py <saved.txt> <save.bin> <nodes.json> <unrelated.bin> [--control <saved.txt of the unrelated save>] [--top 24]
# saved.txt: from `saveflow resume --look <save.bin> --saved`; nodes.json: [{name, offset, size}]
import json, sys
W = 32
def pieces(path):
    with open(path) as f:
        for l in f:
            if l.startswith('STREAM'): p = l.split(); yield int(p[1], 16), int(p[3])
def lengths(name, P, n):
    print(f'{name}: {len(P)} pieces, longest {max((x for _, x in P), default=0)};', ', '.join(f'in pieces of {k} or more {100 * sum(x for _, x in P if x >= k) / n:.1f}%' for k in (24, 256, 1024, 4096)))
def main():
    a = sys.argv[1:]; opt = {}
    for k in ('--control', '--top'):
        if k in a: i = a.index(k); opt[k] = a[i + 1]; del a[i:i + 2]
    D = open(a[1], 'rb').read(); N = json.load(open(a[2])); C = open(a[3], 'rb').read(); P = list(pieces(a[0])); lengths('this save', P, len(D))
    if '--control' in opt: lengths('unrelated save', list(pieces(opt['--control'])), len(C))
    there = {C[i:i + W] for i in range(len(C) - W + 1)}; common = bytearray(len(D)); same = bytearray(len(D))
    for i in range(len(D) - W + 1):
        if D[i:i + W] in there: common[i:i + W] = b'\1' * W
    for at, n in P: same[at:at + n] = b'\1' * n
    def row(name, o, n):
        s = [i for i in range(o, o + n) if not common[i]]; m = sum(same[i] for i in s)
        print(f'  {name[:36]:36} {n:9} bytes, same {100 * sum(same[o:o + n]) / max(1, n):5.1f}%, special {len(s):8}, of them the same {100 * m / max(1, len(s)):5.1f}%')
    row('all', 0, len(D))
    for n in sorted(N, key=lambda n: -n['size'])[:int(opt.get('--top', 24))]: row(n['name'], n['offset'], n['size'])
main()
