把代码的每个流程拆分到单一文件，缓存中间数据，参考下面的文件

==> gen_commit.py <==
import csv
from hashlib import sha256


with open('cache/seed.csv', 'r', encoding='utf-8') as f:
    with open('cache/commit.csv', 'w', newline='', encoding='utf-8') as g:
        w = csv.DictWriter(g, ['uid', 'commit'])
        w.writeheader()
        for t in csv.DictReader(f):
            seed = bytes.fromhex(t['seed'])
            salt = bytes.fromhex(t['salt'])
            m = sha256(salt)
            m.update(seed)
            w.writerow({'uid': t['uid'], 'commit': m.hexdigest()})

==> gen_result.py <==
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

==> gen_reveal.py <==
import csv
from random import random

BAD = 0.0
ORG = '0'

with open('cache/seed.csv', 'r', encoding='utf-8') as f:
    with open('cache/reveal.csv', 'w', newline='', encoding='utf-8') as g:
        w = csv.DictWriter(g, ['uid', 'seed','salt'])
        w.writeheader()
        o = {}
        for t in csv.DictReader(f):
            if t['uid'] == ORG:
                o = t
                continue
            
            seed = t['seed']
            if BAD > random():
                seed = seed[::-1]
     
            w.writerow({'uid': t['uid'], 'seed': seed, 'salt': t['salt']})
        w.writerow({'uid': o['uid'], 'seed': o['seed'], 'salt': o['salt']})
        


==> gen_seed.py <==
import csv
from secrets import token_bytes

with open('cache/users.csv', 'r', encoding='utf-8') as f:
    with open('cache/seed.csv', 'w', newline='', encoding='utf-8') as g:
        fieldnames = ['uid', 'name', ]
        w = csv.DictWriter(g, ['uid', 'seed', 'salt'])
        w.writeheader()
        for user in csv.DictReader(f):
            seed = token_bytes(4).hex()
            salt = token_bytes(16).hex()
            w.writerow({'uid': user['uid'], 'seed': seed, 'salt': salt})

==> gen_user.py <==

import csv
from random import choice


def random_name(n=2) -> str:
    words = []
    for _ in range(n):
        words.append(choice([
            'B', 'P', 'M', 'F', 'D', 'T', 'N', 'L',
            'G', 'K', 'H', 'J', 'Q', 'X',
            'Zh', 'Ch', 'Sh', 'R', 'Z', 'C', 'S'
        ])+choice([
            'a', 'o', 'e', 'i', 'u', 'v',
            'ai', 'ei', 'ui', 'ao', 'ou', 'iu',
            'ie', 'er', 'an', 'en', 'in',
            'un', 'ang', 'eng', 'ing', 'ong',
            'ia', 'iao', 'ian', 'iang', 'iong',
            'ua', 'uo', 'uai', 'uan', 'uang'
        ]))

    return ' '.join(words)


with open('cache/users.csv', 'w', newline='') as f:
    fieldnames = ['uid', 'name', ]
    w = csv.DictWriter(f, fieldnames)
    w.writeheader()
    for i in range(20):
        w.writerow({'uid': i, 'name': random_name()})

        