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
        

