这个代码演示是否基本实现了
import csv
from hashlib import sha256

ORG = '0'

to_name: dict[str] = {}
to_commit: dict[str] = {}
to_reveal: dict[tuple] = {}

with open('cache/users.csv', 'r', encoding='utf-8') as f:
    for t in csv.DictReader(f):
        to_name[t['uid']] = t['name']
with open('cache/commit.csv', 'r', encoding='utf-8') as f:
    for t in csv.DictReader(f):
        to_commit[t['uid']] = t['commit']
with open('cache/reveal.csv', 'r', encoding='utf-8') as f:
    for t in csv.DictReader(f):
        to_reveal[t['uid']] = (t['seed'], t['salt'])

badness = []
for uid, (seed, salt) in to_reveal.items():
    commit = to_commit[uid]
    m = sha256(bytes.fromhex(salt))
    m.update(bytes.fromhex(seed))
    get = m.hexdigest()
    if get != commit:
        badness.append(uid)
        print(
            f'Bad reveal:\n  {uid=} - {to_name[uid]}\n  reveal={seed}; {salt}\n  {commit=}\n  {get=}')

if len(badness) != 0:
    print('------------\nBadness:', len(badness))
    print('List:', '; '.join(
        map(lambda uid: to_name[uid]+f'(uid:{uid})', badness)))
    print('Verify FAIL\nStopped!')
    exit(1)

print('Verify PASS')

pool = []
for uid, (seed, salt) in to_reveal.items():
    pool.append({'uid': uid, 'seed': int(seed, 16), 'sk': seed+salt+uid})

pool = sorted(pool, key=lambda x: x['sk'])

seed = 0
org_index = None
for i, v in enumerate(pool):
    seed = seed ^ v['seed']
    if v['uid'] == ORG:
        org_index = i

if org_index != None:
    pool.pop(org_index)

winner_index = seed % len(pool)
uid = pool[winner_index]['uid']

print(f'Winner: {to_name[uid]} (uid: {uid})')
