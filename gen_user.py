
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
    for i in range(1, 21):
        w.writerow({'uid': i, 'name': random_name()})
