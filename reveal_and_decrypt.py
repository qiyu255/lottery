"""揭示阶段：参与者揭示秘密（可模拟作恶），并解密别人发给自己的份额"""
import csv
import json
from common import (
    ensure_cache_dir, G, ORDER, INFINITY,
    point_to_hex, point_from_hex, hash_commitment, decrypt_share
)

TICKET_INFO = "lottery_round_1"
REVEAL_FAIL_UID = 4   # 模拟该参与者不揭示（设为0表示全部揭示）

def main():
    ensure_cache_dir()
    # 读取缓存
    with open('cache/users.csv', 'r', encoding='utf-8') as f:
        users = list(csv.DictReader(f))
    keys = {}
    with open('cache/keys.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            keys[uid] = {
                'sk': int(row['sk_hex'], 16),
                'pk': point_from_hex(row['pk_hex'])
            }

    commits = {}
    with open('cache/ticket_commits.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            commits[int(row['uid'])] = row['commitment_hex']

    poly_commits = {}
    with open('cache/poly_commits.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            poly_commits[uid] = [point_from_hex(ph) for ph in json.loads(row['poly_commits_json'])]

    # 加密份额结构：enc_shares[from_uid][to_uid] = (A, B, (c,z))
    enc_shares = {}
    with open('cache/encrypted_shares.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            f_uid = int(row['from_uid'])
            t_uid = int(row['to_uid'])
            A = point_from_hex(row['A_hex'])
            B = point_from_hex(row['B_hex'])
            proof = (int(row['c']), int(row['z']))
            if f_uid not in enc_shares:
                enc_shares[f_uid] = {}
            enc_shares[f_uid][t_uid] = (A, B, proof)

    # 读取原始秘密 (s, r)
    secrets_orig = {}
    with open('cache/ticket_secrets.csv', 'r', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            uid = int(row['uid'])
            secrets_orig[uid] = (int(row['s_hex'], 16), int(row['r_hex'], 16))

    # === 揭示阶段：输出揭示数据 ===
    with open('cache/reveal_secrets.csv', 'w', newline='', encoding='utf-8') as out:
        writer = csv.DictWriter(out, ['uid', 's_hex', 'r_hex'])
        writer.writeheader()
        for u in users:
            uid = int(u['uid'])
            if uid == REVEAL_FAIL_UID:
                print(f"参与者 {uid} 未揭示秘密（模拟作恶/离线）")
                continue
            s, r = secrets_orig[uid]
            writer.writerow({'uid': uid, 's_hex': hex(s), 'r_hex': hex(r)})

    # === 解密份额（修正后） ===
    with open('cache/decrypted_shares.csv', 'w', newline='', encoding='utf-8') as out:
        writer = csv.DictWriter(out, ['decryptor_uid', 'sender_uid', 'share_hex'])
        writer.writeheader()

        for u in users:
            my_uid = int(u['uid'])          # 我是接收者
            my_sk = keys[my_uid]['sk']

            # 遍历所有发送者，找出发给 my_uid 的份额
            for sender_uid, recipients in enc_shares.items():
                if sender_uid == my_uid:
                    continue               # 自己不会给自己发
                if my_uid in recipients:   # 该发送者确实给我发了份额
                    A, B, proof = recipients[my_uid]
                    P = decrypt_share(A, B, my_sk)

                    # 验证解密结果是否与发送者的多项式承诺一致
                    sender_C = poly_commits[sender_uid]
                    expected_P = INFINITY
                    for k, Ck in enumerate(sender_C):
                        factor = pow(my_uid, k, ORDER)   # 用我的 uid 计算 f(uid)
                        expected_P = expected_P + factor * Ck

                    if P == expected_P:
                        writer.writerow({
                            'decryptor_uid': my_uid,
                            'sender_uid': sender_uid,
                            'share_hex': point_to_hex(P)
                        })
                    else:
                        print(f"警告：参与者 {my_uid} 解密来自 {sender_uid} 的份额无效，跳过")

    print("揭示阶段完成：reveal_secrets.csv 和 decrypted_shares.csv 已生成。")

if __name__ == '__main__':
    main()