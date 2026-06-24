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
