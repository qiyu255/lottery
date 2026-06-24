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
