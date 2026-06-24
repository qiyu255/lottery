"""为每个参与者生成公私钥对，写入 cache/keys.csv"""
import csv
from common import ensure_cache_dir, random_scalar, G, point_to_hex

ensure_cache_dir()
with open('cache/users.csv', 'r', encoding='utf-8') as f:
    users = list(csv.DictReader(f))

with open('cache/keys.csv', 'w', newline='', encoding='utf-8') as out:
    writer = csv.DictWriter(out, ['uid', 'sk_hex', 'pk_hex'])
    writer.writeheader()
    for u in users:
        uid = int(u['uid'])
        sk = random_scalar()
        pk = sk * G
        writer.writerow({
            'uid': uid,
            'sk_hex': hex(sk),          # 十六进制字符串
            'pk_hex': point_to_hex(pk)  # "x,y" 十六进制
        })
print(f"已生成 {len(users)} 对密钥 → cache/keys.csv")