# compare_types.py <registry.json> <members.txt> <types.json>
# Holds the report of Sledgehammer's `types` command against what `saveflow registry --out --members` found in the same copy.
# Prints counts only, no names of the game.
import collections, json, sys
lab = json.load(open(sys.argv[1])); new = json.load(open(sys.argv[3]))
name = {a: t['name'] for a, t in lab['types'].items()} | {a: k[0] for a, k in lab['kinds'].items()}
old_types = collections.defaultdict(list); new_types = collections.defaultdict(list)
for t in lab['types'].values(): old_types[t['name']].append((t['size'], name.get(t['parent'], ''), sorted((f[0], f[1], name.get(f[2], ''), bool(f[3])) for f in t['fields'])))
for t in new['types']: new_types[t['name']].append((t['size'], t.get('parent') or '', sorted((f['name'], f['offset'], f['kind'], f.get('apart', False)) for f in t.get('fields', []))))
both = [n for n in old_types if n in new_types]
print('types: lab', len(lab['types']), 'new', len(new['types']), '; names in both', len(both), 'only lab', len(old_types.keys() - new_types.keys()), 'only new', len(new_types.keys() - old_types.keys()))
c = collections.Counter()
for n in both:
    a, b = old_types[n][0], new_types[n][0]; c['size same' if a[0] == b[0] else 'size differs'] += 1; c['parent same' if a[1] == b[1] else 'parent differs'] += 1
    c['fields same'] += len(set(a[2]) & set(b[2])); c['fields only lab'] += len(set(a[2]) - set(b[2])); c['fields only new'] += len(set(b[2]) - set(a[2]))
print(dict(c))
m_old = {}; m_new = {}
for l in open(sys.argv[2]):
    ty, fn, way, at, n, same, objects = l.rstrip('\n').split('\t'); m_old[ty, fn] = ([int(x, 16) for x in way.strip('[]').replace(' ', '').split(',') if x], int(at, 16), same == '1')
fs = [(t['name'], f) for t in new['types'] for f in t.get('functions', [])]
for ty, f in fs:
    if 'returns' in f: m_new[ty, f['name']] = (f['returns'].get('through', []), f['returns']['offset'], f['returns']['exact'])
c = collections.Counter()
for k in m_old.keys() | m_new.keys():
    a, b = m_old.get(k), m_new.get(k); kind = ('exact' if (b or a)[2] else 'worked out') + (', behind a pointer' if (b or a)[0] else '')
    c[('only lab' if b is None else 'only new' if a is None else 'same' if a == b else 'same place, one says worked out' if a[:2] == b[:2] else 'different place') + ': ' + kind] += 1
print('functions', len(fs), 'native', sum('rva' in f for _, f in fs), 'members lab', len(m_old), 'new', len(m_new)); print(dict(sorted(c.items())))
places = {(ty, tuple(m[0]), m[1]) for (ty, _), m in m_new.items()}; print('different members', len(places), 'of', len({p[0] for p in places}), 'types,', sum(bool(p[1]) for p in places), 'behind a pointer')
json.dump([[k, m_old.get(k), m_new.get(k)] for k in m_old.keys() | m_new.keys() if (m_old.get(k) or 0) != (m_new.get(k) or 0)], open(sys.argv[3] + '.differences', 'w'), indent=0)
